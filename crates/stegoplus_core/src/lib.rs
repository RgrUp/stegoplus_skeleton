// Public modules for access from CLI or other crates
pub mod crypto;
pub mod header;
pub mod stego;
pub mod errors;
/// Secure password and diceware-passphrase generators.
pub mod generators;
/// In-memory credential vault: data model, CRUD, versioned plaintext
/// (de)serialization, and an in-memory bridge to the existing encrypted
/// PNG pipeline (`embed_vault`/`open_vault`), and safe file persistence of
/// the encrypted vault image (`create_vault_file`/`save_vault_file`/...).
pub mod vault;
/// C-compatible FFI bridge (`stgplus_*` symbols).
pub mod ffi;
/// C-compatible FFI for the credential vault and generators (`stgplus_vault_*`, `stgplus_generate_*`).
pub mod ffi_vault;

// Re-export commonly used functions and types from crypto
pub use crypto::{encrypt_aes_gcm_scrypt, decrypt_aes_gcm_scrypt, Encrypted};
pub use generators::{
    generate_passphrase, generate_passphrase_default, generate_password,
    generate_password_default, GeneratorError, PassphraseOptions, PasswordOptions,
};
pub use vault::{
    create_vault_file, embed_vault, load_vault_file, load_vault_file_with_fallback, open_vault,
    restore_vault_from_backup, save_vault_file, Credential, CredentialSummary, CredentialUpdate,
    LoadedVault, PersistError, SessionError, Vault, VaultError, VaultFingerprint, VaultImageError,
    VaultSession,
};

/*
 The stego module is exposed via `pub mod stego;` above.
 Access stego functionality as `stegoplus_core::stego::...`.
 Do not attempt to re-export individual stego functions here unless those
 symbols actually exist in the `stego` module to avoid unresolved import errors.
*/
