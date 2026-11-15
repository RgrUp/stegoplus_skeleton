use rand::seq::SliceRandom;
use rand::{CryptoRng, Rng, RngCore};

use super::errors::GeneratorError;

const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{};:,.<>/?";

/// Configuration for [`generate_password`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordOptions {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
}

impl Default for PasswordOptions {
    /// 28 characters drawn from all four groups — StegoPlus's default
    /// service-password length.
    fn default() -> Self {
        Self {
            length: 28,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
        }
    }
}

impl PasswordOptions {
    fn enabled_pools(&self) -> Vec<&'static [u8]> {
        let mut pools = Vec::with_capacity(4);
        if self.lowercase {
            pools.push(LOWER);
        }
        if self.uppercase {
            pools.push(UPPER);
        }
        if self.digits {
            pools.push(DIGITS);
        }
        if self.symbols {
            pools.push(SYMBOLS);
        }
        pools
    }
}

/// Generates a password using the default options (28 characters, all
/// four character groups enabled) and the OS-backed CSPRNG.
pub fn generate_password_default() -> Result<String, GeneratorError> {
    generate_password(&PasswordOptions::default(), &mut rand::thread_rng())
}

/// Generates a password from `opts` using `rng`.
///
/// The result always contains at least one character from every enabled
/// group, but the remaining characters and the final ordering are drawn
/// uniformly at random so group membership can't be inferred from
/// position. All selection goes through `Rng::gen_range`, which
/// rejection-samples internally rather than using modulo, so no character
/// within a pool is ever more likely than any other.
pub fn generate_password<R: RngCore + CryptoRng>(
    opts: &PasswordOptions,
    rng: &mut R,
) -> Result<String, GeneratorError> {
    let pools = opts.enabled_pools();
    if pools.is_empty() {
        return Err(GeneratorError::NoCharacterGroupsEnabled);
    }
    if opts.length < pools.len() {
        return Err(GeneratorError::PasswordTooShort {
            min: pools.len(),
            got: opts.length,
        });
    }

    let mut chars: Vec<u8> = Vec::with_capacity(opts.length);

    // Guarantee at least one character from every enabled group.
    for pool in &pools {
        let idx = rng.gen_range(0..pool.len());
        chars.push(pool[idx]);
    }

    // Fill the remaining positions uniformly from the union of enabled pools.
    let combined: Vec<u8> = pools.iter().flat_map(|p| p.iter().copied()).collect();
    for _ in chars.len()..opts.length {
        let idx = rng.gen_range(0..combined.len());
        chars.push(combined[idx]);
    }

    // Shuffle so the guaranteed characters aren't always first.
    chars.shuffle(rng);

    Ok(String::from_utf8(chars).expect("character pools are ASCII"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;
    use std::collections::HashSet;

    #[test]
    fn default_length_is_28() {
        let pw = generate_password(&PasswordOptions::default(), &mut rand::thread_rng()).unwrap();
        assert_eq!(pw.chars().count(), 28);
    }

    #[test]
    fn respects_custom_lengths() {
        for len in [4, 8, 16, 64, 200] {
            let opts = PasswordOptions { length: len, ..Default::default() };
            let pw = generate_password(&opts, &mut rand::thread_rng()).unwrap();
            assert_eq!(pw.len(), len);
        }
    }

    #[test]
    fn only_contains_permitted_characters() {
        let opts = PasswordOptions {
            length: 500,
            lowercase: true,
            uppercase: false,
            digits: true,
            symbols: false,
        };
        let pw = generate_password(&opts, &mut rand::thread_rng()).unwrap();
        let allowed: HashSet<u8> = LOWER.iter().chain(DIGITS.iter()).copied().collect();
        assert!(pw.bytes().all(|b| allowed.contains(&b)));
    }

    #[test]
    fn required_groups_are_always_represented() {
        let opts = PasswordOptions {
            length: 10,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
        };
        for _ in 0..500 {
            let pw = generate_password(&opts, &mut rand::thread_rng()).unwrap();
            assert!(pw.bytes().any(|b| LOWER.contains(&b)), "missing lowercase in {pw}");
            assert!(pw.bytes().any(|b| UPPER.contains(&b)), "missing uppercase in {pw}");
            assert!(pw.bytes().any(|b| DIGITS.contains(&b)), "missing digit in {pw}");
            assert!(pw.bytes().any(|b| SYMBOLS.contains(&b)), "missing symbol in {pw}");
        }
    }

    #[test]
    fn rejects_no_groups_enabled() {
        let opts = PasswordOptions {
            length: 10,
            lowercase: false,
            uppercase: false,
            digits: false,
            symbols: false,
        };
        assert_eq!(
            generate_password(&opts, &mut rand::thread_rng()),
            Err(GeneratorError::NoCharacterGroupsEnabled)
        );
    }

    #[test]
    fn rejects_length_shorter_than_enabled_group_count() {
        let opts = PasswordOptions {
            length: 2,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
        };
        assert_eq!(
            generate_password(&opts, &mut rand::thread_rng()),
            Err(GeneratorError::PasswordTooShort { min: 4, got: 2 })
        );
    }

    #[test]
    fn minimum_valid_length_equals_enabled_group_count_succeeds() {
        let opts = PasswordOptions {
            length: 4,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
        };
        let pw = generate_password(&opts, &mut rand::thread_rng()).unwrap();
        assert_eq!(pw.len(), 4);
    }

    #[test]
    fn digit_selection_is_not_modulo_biased() {
        // Draw a large sample of single-digit passwords and check every
        // digit appears with roughly equal frequency (loose chi-square-style
        // bound, generous enough to avoid flaking on a true CSPRNG).
        let opts = PasswordOptions {
            length: 1,
            lowercase: false,
            uppercase: false,
            digits: true,
            symbols: false,
        };
        let mut counts = [0u32; 10];
        let trials = 50_000;
        for _ in 0..trials {
            let pw = generate_password(&opts, &mut rand::thread_rng()).unwrap();
            let d = pw.as_bytes()[0] - b'0';
            counts[d as usize] += 1;
        }
        let expected = trials as f64 / 10.0;
        for (digit, &count) in counts.iter().enumerate() {
            let deviation = (count as f64 - expected).abs() / expected;
            assert!(deviation < 0.15, "digit {digit} count {count} deviates too far from expected {expected}");
        }
    }

    #[test]
    fn seeded_rng_is_deterministic() {
        let opts = PasswordOptions::default();
        let a = generate_password(&opts, &mut StdRng::seed_from_u64(42)).unwrap();
        let b = generate_password(&opts, &mut StdRng::seed_from_u64(42)).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn different_seeds_produce_different_passwords() {
        let opts = PasswordOptions::default();
        let a = generate_password(&opts, &mut StdRng::seed_from_u64(1)).unwrap();
        let b = generate_password(&opts, &mut StdRng::seed_from_u64(2)).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn default_helper_uses_csprng_and_varies_across_calls() {
        let a = generate_password_default().unwrap();
        let b = generate_password_default().unwrap();
        assert_eq!(a.len(), 28);
        assert_ne!(a, b);
    }
}
