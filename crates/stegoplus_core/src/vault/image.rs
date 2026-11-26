//! Bridges the in-memory [`super::Vault`] (and its `VLT1` plaintext
//! serialization) to StegoPlus's existing encrypted PNG pipeline
//! ([`crate::stego::encrypt_and_embed_png`] /
//! [`crate::stego::extract_and_decrypt_png`]).
//!
//! This module adds no new cryptography, image format, or serialization
//! logic — it only sequences the existing pieces:
//! `Vault -> VLT1 bytes -> AES-256-GCM/scrypt -> PNG`, and back. See
//! `CREDENTIAL_VAULT_FORMAT_DESIGN.md` §2 for why this composition needs
//! no changes to `crypto.rs`, `stego.rs`, or `header.rs`.
//!
//! Strictly in-memory: nothing here touches the filesystem. [`embed_vault`]
//! takes cover PNG bytes and returns stego PNG bytes; the caller decides
//! whether, and how, to persist them (out of scope for this phase).
//!
//! ## Memory handling
//! The plaintext `VLT1` bytes produced by [`super::serialize`] (inside
//! [`embed_vault`]) and recovered by [`super::deserialize`]'s input
//! (inside [`open_vault`]) are each held only in a local
//! [`zeroize::Zeroizing`] buffer, zeroized when that buffer drops at the
//! end of the call. This does not cover every copy in the chain: the
//! cover/stego PNG byte slices the caller passes in and gets back are
//! plain `&[u8]`/`Vec<u8>` (they are image bytes, not vault plaintext, by
//! the time they leave this module), and the individual `Credential`
//! fields inside the returned [`Vault`] carry their own
//! [`zeroize::Zeroizing`] protection as documented in [`super`].

use thiserror::Error;
use zeroize::Zeroizing;

use super::{deserialize, serialize, Vault, VaultError};

/// Errors from bridging a [`Vault`] through the encrypted PNG pipeline.
///
/// `Display` deliberately stays generic for the two crypto-boundary
/// variants ([`Self::EmbedFailed`], [`Self::ExtractFailed`]) rather than
/// echoing the specific underlying reason (wrong passphrase vs.
/// corrupted image vs. insufficient capacity vs. bad header, etc.).
/// `stego::extract_and_decrypt_png` already collapses "wrong passphrase"
/// and "corrupted ciphertext" into one AES-GCM authentication failure —
/// that's the correct behavior for an AEAD, and re-surfacing a
/// finer-grained reason at this layer would reopen exactly the oracle
/// that collapsing them was meant to close. The underlying
/// [`anyhow::Error`] is kept as `source()` for local debugging, not for
/// display to an end user or inclusion in a UI-facing message.
///
/// [`Self::Serialize`] and [`Self::Deserialize`] are safe to display in
/// full: a [`VaultError`] never contains field content (service, URL,
/// password, notes — see `vault::errors`), and "the decrypted bytes
/// aren't a valid vault" reveals nothing about the passphrase, since
/// decryption has already succeeded by the time that variant can occur.
#[derive(Error, Debug)]
pub enum VaultImageError {
    #[error("the master passphrase must not be empty")]
    EmptyPassphrase,

    #[error("failed to serialize vault: {0}")]
    Serialize(#[source] VaultError),

    #[error("failed to encrypt and embed the vault into the cover image")]
    EmbedFailed(#[source] anyhow::Error),

    #[error("failed to extract and decrypt the vault image")]
    ExtractFailed(#[source] anyhow::Error),

    #[error("decrypted data is not a valid vault: {0}")]
    Deserialize(#[source] VaultError),
}

/// Serializes `vault` to its `VLT1` plaintext form, encrypts it with
/// `passphrase` (AES-256-GCM, scrypt-derived key — unchanged from
/// [`crate::crypto`]), and embeds the result into `cover_png`.
///
/// Returns the resulting stego PNG bytes. Neither `vault` nor
/// `cover_png` is modified.
///
/// An empty `passphrase` is rejected with
/// [`VaultImageError::EmptyPassphrase`] before any serialization happens:
/// a credential vault sealed under an empty master passphrase would be
/// readable by anyone holding the image.
pub fn embed_vault(vault: &Vault, cover_png: &[u8], passphrase: &[u8]) -> Result<Vec<u8>, VaultImageError> {
    if passphrase.is_empty() {
        return Err(VaultImageError::EmptyPassphrase);
    }
    let plaintext = Zeroizing::new(serialize(vault).map_err(VaultImageError::Serialize)?);
    crate::stego::encrypt_and_embed_png(cover_png, &plaintext, passphrase).map_err(VaultImageError::EmbedFailed)
}

/// Extracts and decrypts `stego_png` with `passphrase`, then
/// deserializes the recovered plaintext into a [`Vault`].
///
/// A wrong passphrase or a corrupted image both fail via
/// [`VaultImageError::ExtractFailed`], before any plaintext is produced.
/// A correctly-decrypted payload that isn't a valid `VLT1` vault fails
/// via [`VaultImageError::Deserialize`] — in either failure case, no
/// partially-reconstructed [`Vault`] is ever returned (see
/// `vault::codec::deserialize`, which only returns a `Vault` once the
/// entire blob has parsed successfully).
pub fn open_vault(stego_png: &[u8], passphrase: &[u8]) -> Result<Vault, VaultImageError> {
    let plaintext = Zeroizing::new(
        crate::stego::extract_and_decrypt_png(stego_png, passphrase).map_err(VaultImageError::ExtractFailed)?,
    );
    deserialize(&plaintext).map_err(VaultImageError::Deserialize)
}
