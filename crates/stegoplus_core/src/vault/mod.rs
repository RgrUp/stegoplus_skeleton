//! In-memory credential vault: data model, CRUD operations, and
//! versioned plaintext (de)serialization, per
//! `CREDENTIAL_VAULT_FORMAT_DESIGN.md`.
//!
//! ## What this module does *not* do
//! - **No new cryptography, image format, or disk I/O.** [`serialize`]
//!   produces the plaintext that [`embed_vault`] hands to
//!   [`crate::crypto::encrypt_aes_gcm_scrypt`] and [`crate::stego`]
//!   unchanged; [`open_vault`] / [`deserialize`] consume the plaintext
//!   recovered from the reverse path. Nothing in this module writes
//!   plaintext vault bytes to disk — [`embed_vault`] and [`open_vault`]
//!   work entirely on in-memory PNG byte buffers. The `persist` functions
//!   ([`create_vault_file`], [`save_vault_file`], [`load_vault_file`],
//!   [`restore_vault_from_backup`], ...) write only the resulting
//!   *encrypted* PNG, via verified temp files, atomic rename, a
//!   one-generation encrypted backup, an exclusive lock, and fingerprint
//!   (optimistic concurrency) checks.
//! - **No UI, no CLI, no FFI.** Pure Rust data/logic only.
//!
//! ## Memory handling
//! `password` and `notes` are stored in [`zeroize::Zeroizing`] buffers on
//! [`Credential`], so the backing allocation is overwritten when a field
//! is replaced ([`CredentialUpdate`]) or the credential is dropped
//! (including [`Vault::delete_credential`]'s removal). This is real but
//! partial protection — it does **not** cover:
//! - The `String`s a caller passes into [`Vault::add_credential`] or
//!   builds a [`CredentialUpdate`] from; ownership moves in, but whatever
//!   produced that `String` may have left copies behind (e.g. earlier
//!   buffers, or a value cloned before the call).
//! - [`serialize`]'s output `Vec<u8>` — it is, by design, the plaintext
//!   about to be encrypted, so it necessarily holds every secret in the
//!   clear; nothing in this phase zeroizes it, since the encrypting layer
//!   (not yet implemented) is what should own that buffer's lifetime.
//! - [`deserialize`]'s intermediate `String`s, built via
//!   `String::from_utf8` from the input slice, before they're wrapped
//!   into `Zeroizing` inside [`Credential::from_parts`].
//! - [`Credential::password`]/[`Credential::notes`] return plain `&str`;
//!   anything the caller does with that borrow (clone it, print it) is
//!   outside this module's control.
//!
//! Custom `Debug` impls on [`Credential`] and [`CredentialUpdate`] redact
//! `password` and `notes` so neither can leak via `{:?}`, logging macros,
//! or panic/assert messages. [`VaultError`] never embeds field content.

mod codec;
mod credential;
mod errors;
mod image;
mod persist;
mod store;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod image_tests;
#[cfg(test)]
mod persist_tests;

pub use codec::{deserialize, serialize, VAULT_MAGIC, VAULT_VERSION};
pub use credential::{Credential, CredentialSummary, CredentialUpdate};
pub use errors::VaultError;
pub use image::{embed_vault, open_vault, VaultImageError, MAX_IMAGE_DIMENSION, MAX_IMAGE_PIXELS};
pub use persist::{
    backup_path_for, cleanup_stale_temp_files, create_vault_file, load_vault_file,
    load_vault_file_with_fallback, lock_path_for, restore_vault_from_backup, save_vault_file,
    Durability, LoadSource, LoadedVault, PersistError, RestoreReport, SaveReport, VaultFingerprint,
    MAX_VAULT_IMAGE_BYTES,
};
pub use store::Vault;

/// Maximum number of credentials a vault will hold, or accept while
/// decoding. Ten thousand is already far beyond what a personal
/// credential vault needs; the real purpose of the cap is to bound
/// worst-case allocation when `entry_count` comes from untrusted
/// (decrypted-but-not-yet-validated) data.
pub const MAX_ENTRIES: u32 = 10_000;

/// Maximum byte length of a single field value (service, username,
/// password, url, or notes). Comfortably larger than any realistic
/// value, including a generated 28-character password or a long note;
/// exists to bound allocation during decode.
pub const MAX_FIELD_LEN: usize = 8192;

/// Maximum total byte length of a serialized vault blob, checked before
/// any decoding begins (in addition to, not instead of, the
/// `MAX_ENTRIES` check on the declared entry count).
pub const MAX_BLOB_LEN: usize = 16 * 1024 * 1024;
