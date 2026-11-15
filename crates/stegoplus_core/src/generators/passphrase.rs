use std::sync::OnceLock;

use rand::{CryptoRng, Rng, RngCore};

use super::errors::GeneratorError;

/// The authentic EFF long wordlist (5-dice diceware, 7776 entries),
/// embedded at compile time so the generator has no filesystem dependency
/// at runtime.
const WORDLIST_RAW: &str = include_str!("../../assets/eff_large_wordlist.txt");

/// Number of entries in the EFF long wordlist (6^5 dice combinations).
pub const WORDLIST_LEN: usize = 7776;

static WORDLIST: OnceLock<Vec<&'static str>> = OnceLock::new();

/// Parses the embedded wordlist once and caches it. Each line is
/// `<5-digit dice roll><whitespace><word>`; only the word is kept.
fn wordlist() -> &'static [&'static str] {
    WORDLIST.get_or_init(|| {
        WORDLIST_RAW
            .lines()
            .filter_map(|line| line.split_whitespace().last())
            .collect()
    })
}

/// Configuration for [`generate_passphrase`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PassphraseOptions {
    pub word_count: usize,
}

impl Default for PassphraseOptions {
    /// Six words — the diceware-recommended minimum for a stand-alone passphrase.
    fn default() -> Self {
        Self { word_count: 6 }
    }
}

/// Generates a passphrase using the default options (six words) and the
/// OS-backed CSPRNG.
pub fn generate_passphrase_default() -> Result<String, GeneratorError> {
    generate_passphrase(&PassphraseOptions::default(), &mut rand::thread_rng())
}

/// Generates a diceware-style passphrase from `opts` using `rng`.
///
/// Each word is drawn independently and uniformly from the EFF long
/// wordlist via `Rng::gen_range` (rejection-sampled, not modulo-biased),
/// then joined with a space. A handful of EFF wordlist entries (e.g.
/// `t-shirt`, `yo-yo`) already contain a hyphen, so `-` is not usable as
/// the word separator without making the split ambiguous.
pub fn generate_passphrase<R: RngCore + CryptoRng>(
    opts: &PassphraseOptions,
    rng: &mut R,
) -> Result<String, GeneratorError> {
    if opts.word_count < 1 {
        return Err(GeneratorError::WordCountTooLow { got: opts.word_count });
    }

    let words = wordlist();
    let mut picked = Vec::with_capacity(opts.word_count);
    for _ in 0..opts.word_count {
        let idx = rng.gen_range(0..words.len());
        picked.push(words[idx]);
    }

    Ok(picked.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;
    use std::collections::HashSet;

    #[test]
    fn default_word_count_is_6() {
        let phrase = generate_passphrase(&PassphraseOptions::default(), &mut rand::thread_rng()).unwrap();
        assert_eq!(phrase.split(' ').count(), 6);
    }

    #[test]
    fn respects_configurable_word_count() {
        for count in [1, 3, 10, 20] {
            let opts = PassphraseOptions { word_count: count };
            let phrase = generate_passphrase(&opts, &mut rand::thread_rng()).unwrap();
            assert_eq!(phrase.split(' ').count(), count);
        }
    }

    #[test]
    fn rejects_zero_word_count() {
        let opts = PassphraseOptions { word_count: 0 };
        assert_eq!(
            generate_passphrase(&opts, &mut rand::thread_rng()),
            Err(GeneratorError::WordCountTooLow { got: 0 })
        );
    }

    #[test]
    fn every_word_comes_from_the_wordlist() {
        let opts = PassphraseOptions { word_count: 12 };
        let phrase = generate_passphrase(&opts, &mut rand::thread_rng()).unwrap();
        let list = wordlist();
        for word in phrase.split(' ') {
            assert!(list.contains(&word), "{word} is not in the EFF wordlist");
        }
    }

    #[test]
    fn wordlist_integrity_matches_authentic_eff_long_list() {
        let list = wordlist();
        assert_eq!(list.len(), WORDLIST_LEN, "EFF long wordlist must have exactly 7776 entries");

        let unique: HashSet<&str> = list.iter().copied().collect();
        assert_eq!(unique.len(), WORDLIST_LEN, "wordlist must contain no duplicate words");

        // A few authentic entries (t-shirt, yo-yo, ...) contain an internal
        // hyphen, so lowercase ASCII letters plus `-` is the real alphabet.
        for word in list {
            assert!(
                !word.is_empty()
                    && !word.contains(' ')
                    && word.chars().all(|c| c.is_ascii_lowercase() || c == '-'),
                "word {word:?} must be non-empty lowercase ASCII (hyphens allowed)"
            );
        }
    }

    #[test]
    fn seeded_rng_is_deterministic() {
        let opts = PassphraseOptions::default();
        let a = generate_passphrase(&opts, &mut StdRng::seed_from_u64(7)).unwrap();
        let b = generate_passphrase(&opts, &mut StdRng::seed_from_u64(7)).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn different_seeds_produce_different_passphrases() {
        let opts = PassphraseOptions::default();
        let a = generate_passphrase(&opts, &mut StdRng::seed_from_u64(1)).unwrap();
        let b = generate_passphrase(&opts, &mut StdRng::seed_from_u64(2)).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn default_helper_uses_csprng_and_varies_across_calls() {
        // 6 words from a 7776-word list gives ~7776^6 possibilities, so a
        // collision between two independent calls is practically impossible.
        let a = generate_passphrase_default().unwrap();
        let b = generate_passphrase_default().unwrap();
        assert_eq!(a.split(' ').count(), 6);
        assert_ne!(a, b);
    }
}
