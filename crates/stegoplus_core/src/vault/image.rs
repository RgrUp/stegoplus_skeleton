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

/// Largest width or height accepted for a cover or vault image.
pub const MAX_IMAGE_DIMENSION: u32 = 8192;

/// Largest pixel count accepted for a cover or vault image (16.7 MP, e.g.
/// a 4096x4096 or 4032x3024 iPhone photo). Decoding allocates about 4
/// bytes per pixel for the RGBA8 working buffer (more transiently for
/// 16-bit PNGs), so this bounds a single decode to roughly 64-192 MiB,
/// which is conservative enough for a future iOS app (app extensions have
/// much tighter limits; callers there should use smaller covers).
pub const MAX_IMAGE_PIXELS: u64 = 4096 * 4096;

/// What went wrong reading an image's header for the size check.
enum HeaderCheck {
    TooLarge { width: u32, height: u32 },
    Invalid(anyhow::Error),
}

/// Reads only the PNG signature and the mandatory leading `IHDR` chunk
/// (fixed offsets, per the PNG spec) and enforces the size limits, so a
/// hostile image with huge declared dimensions is rejected before any
/// decoder allocates anything proportional to them. Non-PNG input is
/// rejected. Full validation is still left to the PNG decoder.
fn check_png_dimensions(png: &[u8]) -> Result<(), HeaderCheck> {
    const SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    // signature(8) | IHDR length(4) = 13 | "IHDR"(4) | width(4) | height(4)
    if png.len() < 24 || &png[0..8] != SIGNATURE {
        return Err(HeaderCheck::Invalid(anyhow::anyhow!("not a PNG image")));
    }
    if png[8..12] != 13u32.to_be_bytes() || &png[12..16] != b"IHDR" {
        return Err(HeaderCheck::Invalid(anyhow::anyhow!("PNG does not start with a valid IHDR chunk")));
    }
    let width = u32::from_be_bytes([png[16], png[17], png[18], png[19]]);
    let height = u32::from_be_bytes([png[20], png[21], png[22], png[23]]);
    if width > MAX_IMAGE_DIMENSION || height > MAX_IMAGE_DIMENSION || (width as u64) * (height as u64) > MAX_IMAGE_PIXELS {
        return Err(HeaderCheck::TooLarge { width, height });
    }
    Ok(())
}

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

    /// The cover or vault image declares dimensions above
    /// [`MAX_IMAGE_DIMENSION`] / [`MAX_IMAGE_PIXELS`]. Rejected from the
    /// PNG header alone, before any pixel data is decoded.
    #[error("image is {width}x{height}, exceeding the vault image size limits")]
    ImageTooLarge { width: u32, height: u32 },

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
///
/// `cover_png` must be a PNG within [`MAX_IMAGE_DIMENSION`] /
/// [`MAX_IMAGE_PIXELS`] ([`VaultImageError::ImageTooLarge`] otherwise;
/// a non-PNG cover fails with [`VaultImageError::EmbedFailed`]).
pub fn embed_vault(vault: &Vault, cover_png: &[u8], passphrase: &[u8]) -> Result<Vec<u8>, VaultImageError> {
    if passphrase.is_empty() {
        return Err(VaultImageError::EmptyPassphrase);
    }
    match check_png_dimensions(cover_png) {
        Ok(()) => {}
        Err(HeaderCheck::TooLarge { width, height }) => return Err(VaultImageError::ImageTooLarge { width, height }),
        Err(HeaderCheck::Invalid(e)) => return Err(VaultImageError::EmbedFailed(e)),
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
///
/// Images over the size limits fail with
/// [`VaultImageError::ImageTooLarge`] before pixel data is decoded;
/// non-PNG input fails with [`VaultImageError::ExtractFailed`].
pub fn open_vault(stego_png: &[u8], passphrase: &[u8]) -> Result<Vault, VaultImageError> {
    match check_png_dimensions(stego_png) {
        Ok(()) => {}
        Err(HeaderCheck::TooLarge { width, height }) => return Err(VaultImageError::ImageTooLarge { width, height }),
        Err(HeaderCheck::Invalid(e)) => return Err(VaultImageError::ExtractFailed(e)),
    }
    let plaintext = Zeroizing::new(
        crate::stego::extract_and_decrypt_png(stego_png, passphrase).map_err(VaultImageError::ExtractFailed)?,
    );
    deserialize(&plaintext).map_err(VaultImageError::Deserialize)
}
