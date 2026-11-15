//! Secure credential generators: fixed-length passwords and diceware-style
//! passphrases, both backed by a cryptographically secure RNG.
//!
//! These generators are standalone — they do not read or write the PNG
//! steganography format or any vault, and they do not depend on
//! [`crate::crypto`] or [`crate::stego`]. They only produce candidate
//! secrets for a human, or a future vault, to store.

mod errors;
pub mod passphrase;
pub mod password;

pub use errors::GeneratorError;
pub use passphrase::{generate_passphrase, generate_passphrase_default, PassphraseOptions};
pub use password::{generate_password, generate_password_default, PasswordOptions};
