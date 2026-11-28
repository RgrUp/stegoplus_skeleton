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
//! (including [`Vault::delete_credential`]'s removal). Additionally:
//! - [`serialize`] sizes its output exactly and writes it into a single
//!   allocation (no reallocation leaves partial plaintext copies behind);
//!   [`embed_vault`] holds that buffer in `Zeroizing`.
//! - [`deserialize`] holds every decoded field in `Zeroizing` until the
//!   entry is complete and validates UTF-8 without copying, so failures
//!   partway through an entry wipe what was already decoded.
//! - [`CredentialUpdate`] wipes its password/notes when dropped unapplied
//!   (e.g. after an error).
//! - The stego layer no longer copies the plaintext before encryption and
//!   holds decrypted/decompressed buffers in `Zeroizing`.
//!
//! This is best-effort, partial protection. It does **not** cover:
//! - `service`, `username` and `url`, which are plain `String`s by design.
//! - The `String`s a caller passes into [`Vault::add_credential`] or
//!   builds a [`CredentialUpdate`] from; ownership moves in, but whatever
//!   produced that `String` may have left copies behind (e.g. earlier
//!   buffers, or a value cloned before the call).
//! - [`serialize`]'s returned `Vec<u8>` when called directly: the caller
//!   owns it and must wipe it.
//! - Copies made inside dependencies: zstd's internal (de)compression
//!   buffers, AES-GCM/scrypt internals, and the image codec.
//! - Compiler-introduced copies (moves, spills to the stack/registers),
//!   swap/hibernation, and core dumps.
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
pub(crate) use persist::{load_with_fallback_with_image, read_saved_image};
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
