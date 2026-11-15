// Public modules for access from CLI or other crates
pub mod crypto;
pub mod header;
pub mod stego;
pub mod errors;
/// Secure password and diceware-passphrase generators.
pub mod generators;
/// In-memory credential vault: data model, CRUD, and versioned
/// plaintext (de)serialization (no encryption or image embedding yet).
pub mod vault;
/// C-compatible FFI bridge (`stgplus_*` symbols).
pub mod ffi;

// Re-export commonly used functions and types from crypto
pub use crypto::{encrypt_aes_gcm_scrypt, decrypt_aes_gcm_scrypt, Encrypted};
pub use generators::{
    generate_passphrase, generate_passphrase_default, generate_password,
    generate_password_default, GeneratorError, PassphraseOptions, PasswordOptions,
};
pub use vault::{Credential, CredentialSummary, CredentialUpdate, Vault, VaultError};

/*
 The stego module is exposed via `pub mod stego;` above.
 Access stego functionality as `stegoplus_core::stego::...`.
 Do not attempt to re-export individual stego functions here unless those
 symbols actually exist in the `stego` module to avoid unresolved import errors.
*/
