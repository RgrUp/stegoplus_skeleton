use anyhow::{Context, Result};
use image::{ImageBuffer, Rgba, DynamicImage, GenericImageView, GenericImage};
use image::Pixel;
use std::io::Cursor;
use std::path::Path;
use crate::header::{Header, MAGIC, Flags, Cipher};
use crate::crypto; // your encrypt/decrypt functions
use zstd::stream::encode_all;
use zeroize::Zeroizing;
use std::fs;

/// Debug tracing (lengths, nonce, salt; never keys or plaintext). Only in
/// debug builds with `STEGOPLUS_DEBUG` set, and on stderr, so it never mixes
/// into a front end's stdout (e.g. a secret printed by the CLI).
macro_rules! dprintln {
    ($($arg:tt)*) => {
        if cfg!(debug_assertions) && std::env::var_os("STEGOPLUS_DEBUG").is_some() {
            eprintln!($($arg)*);
        }
    };
}

pub struct CoverAnalysis {
    pub pixels: u64,
    pub bits_per_pixel_used: u8, // using 2 bits (R,B)
    pub capacity_bytes: u64,
}

pub fn analyze_cover(path: &Path) -> Result<CoverAnalysis> {
    let img = image::open(path)
        .with_context(|| format!("Failed to open image: {}", path.display()))?;
    let (w, h) = img.dimensions();
    let pixels = (w as u64) * (h as u64);
    let channels_used = 2u64; // R + B
    let _capacity_bits = pixels * channels_used * 8; // 8 pixels per byte? No: we’ll store 1 bit per channel per pixel.
    // Correct capacity for 2 bits per pixel:
    let capacity_bytes = (pixels * 2) / 8;
    Ok(CoverAnalysis {
        pixels,
        bits_per_pixel_used: 2,
        capacity_bytes,
    })
}

/* ---------------- LSB helpers (R and B channel only) ---------------- */

#[inline]
fn set_lsb(byte: u8, bit: u8) -> u8 { (byte & 0xFE) | (bit & 1) }

#[inline]
fn get_lsb(byte: u8) -> u8 { byte & 1 }

// Embed bits into an RGBA8 buffer (R then B channels per pixel)
fn embed_bits_into_rgba8(buf: &mut ImageBuffer<Rgba<u8>, Vec<u8>>, bits: &[u8]) -> anyhow::Result<()> {
    let (w, h) = buf.dimensions();
    let mut bit_idx = 0usize;
    for y in 0..h {
        for x in 0..w {
            if bit_idx >= bits.len() { return Ok(()); }
            let px = buf.get_pixel_mut(x, y);
            // R
            if bit_idx < bits.len() {
                px.0[0] = set_lsb(px.0[0], bits[bit_idx]); bit_idx += 1;
            }
            // B
            if bit_idx < bits.len() {
                px.0[2] = set_lsb(px.0[2], bits[bit_idx]); bit_idx += 1;
            }
            if bit_idx >= bits.len() { return Ok(()); }
        }
    }
    anyhow::bail!("Not enough capacity in image");
}

// Extract EXACT number of bytes from an RGBA8 buffer at a byte offset
fn extract_bytes_from_rgba8(buf: &ImageBuffer<Rgba<u8>, Vec<u8>>, start_bytes: usize, length_bytes: usize) -> Vec<u8> {
    let (w, h) = buf.dimensions();
    let start_bits = start_bytes * 8;
    let need_bits  = length_bytes * 8;

    let mut out_bits = Vec::with_capacity(need_bits);
    let mut bit_pos: usize = 0;

    'outer: for y in 0..h {
        for x in 0..w {
            let px = buf.get_pixel(x, y);
            // R bit
            if bit_pos >= start_bits && out_bits.len() < need_bits { out_bits.push(get_lsb(px.0[0])); }
            bit_pos += 1; if out_bits.len() >= need_bits { break 'outer; }
            // B bit
            if bit_pos >= start_bits && out_bits.len() < need_bits { out_bits.push(get_lsb(px.0[2])); }
            bit_pos += 1; if out_bits.len() >= need_bits { break 'outer; }
        }
    }

    // Pack MSB-first to bytes
    let mut out = Vec::with_capacity(length_bytes);
    let mut cur: u8 = 0;
    for (i, b) in out_bits.iter().enumerate() {
        cur = (cur << 1) | (b & 1);
        if i % 8 == 7 { out.push(cur); cur = 0; }
    }
    if out_bits.len() % 8 != 0 {
        cur <<= (8 - (out_bits.len() % 8)) as u8;
        out.push(cur);
    }
    out
}

/* ---------------- Encode/decode bit stream over image ---------------- */

fn _embed_bits_into_image(img: &mut DynamicImage, bits: &[u8]) -> Result<()> {
    // iterate pixels; for each pixel use R then B channel LSB
    let (w,h) = img.dimensions();
    let mut bit_idx = 0usize;
    for y in 0..h {
        for x in 0..w {
            if bit_idx >= bits.len() { return Ok(()); }
            let mut px = img.get_pixel(x, y).to_rgba();
            // R channel
            if bit_idx < bits.len() {
                let b = bits[bit_idx];
                px.0[0] = set_lsb(px.0[0], b);
                bit_idx += 1;
            }
            // B channel
            if bit_idx < bits.len() {
                let b = bits[bit_idx];
                px.0[2] = set_lsb(px.0[2], b);
                bit_idx += 1;
            }
            img.put_pixel(x, y, Rgba(px.0));
            if bit_idx >= bits.len() { return Ok(()); }
        }
    }
    anyhow::bail!("Not enough capacity in image");
}

fn _extract_bytes_from_image(img: &image::DynamicImage, start_bytes: usize, length_bytes: usize) -> Vec<u8> {
    use image::GenericImageView;
    let (w, h) = img.dimensions();
    let start_bits = start_bytes * 8;
    let need_bits  = length_bytes * 8;

    let mut out_bits = Vec::with_capacity(need_bits);
    let mut bit_pos: usize = 0;

    'outer: for y in 0..h {
        for x in 0..w {
            // R then B
            let px = img.get_pixel(x, y).to_rgba();

            // R bit
            if bit_pos >= start_bits && out_bits.len() < need_bits {
                out_bits.push(px.0[0] & 1);
            }
            bit_pos += 1;
            if out_bits.len() >= need_bits { break 'outer; }

            // B bit
            if bit_pos >= start_bits && out_bits.len() < need_bits {
                out_bits.push(px.0[2] & 1);
            }
            bit_pos += 1;
            if out_bits.len() >= need_bits { break 'outer; }
        }
    }

    // pack MSB-first (matches your bytes_to_bits)
    let mut out = Vec::with_capacity(length_bytes);
    let mut cur: u8 = 0;
    for (i, b) in out_bits.iter().enumerate() {
        cur = (cur << 1) | (b & 1);
        if i % 8 == 7 {
            out.push(cur);
            cur = 0;
        }
    }
    if out_bits.len() % 8 != 0 {
        cur <<= (8 - (out_bits.len() % 8)) as u8;
        out.push(cur);
    }
    out
}

// vs code had me add this double check later!!!
//fn extract_bits_from_image(img: &image::DynamicImage, length_bits: usize) -> Vec<u8> {
  //  let bytes_needed = (length_bits + 7) / 8;
    //let bytes = extract_bytes_from_image(img, 0, bytes_needed);
    //let mut out = Vec::with_capacity(length_bits);
    //for byte in bytes {
      //  for i in (0..8).rev() {
        //    if out.len() < length_bits {
          //      out.push((byte >> i) & 1);
            //}
//        }
//    }
//   out
//}

/* ---------------- Bit packing helpers ---------------- */

fn bytes_to_bits(data: &[u8]) -> Vec<u8> {
    let mut bits = Vec::with_capacity(data.len() * 8);
    for &byte in data {
        for i in (0..8).rev() {
            bits.push(((byte >> i) & 1) as u8);
        }
    }
    bits
}

fn _bits_to_bytes(bits: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity((bits.len() + 7) / 8);
    let mut cur: u8 = 0;
    for (i, &b) in bits.iter().enumerate() {
        cur = (cur << 1) | (b & 1);
        if i % 8 == 7 {
            out.push(cur);
            cur = 0;
        }
    }
    // If bits not multiple of 8, left-pad the final byte
    let rem = bits.len() % 8;
    if rem != 0 {
        cur <<= (8 - rem) as u8;
        out.push(cur);
    }
    out
}

/* ---------------- Shared in-memory embed pipeline ---------------- */

/// Compress (optional), encrypt, build the header, verify capacity, and LSB-embed
/// the resulting stream into the provided RGBA8 buffer.
///
/// This performs no filesystem access; it is the shared core used by `hide_file`
/// (and, later, by in-memory / FFI entry points).
fn embed_payload_into_rgba8(
    rgba: &mut ImageBuffer<Rgba<u8>, Vec<u8>>,
    plaintext: &[u8],
    passphrase: &[u8],
    compress_level: i32, // 0 = off, else 0..=21 zstd
) -> Result<()> {
    // compress (optional). The uncompressed path borrows `plaintext`
    // instead of copying it; a compressed copy is still plaintext-derived,
    // so it lives in `Zeroizing` and is wiped on every return path.
    let compressed: Option<Zeroizing<Vec<u8>>> = if compress_level > 0 {
        Some(Zeroizing::new(
            encode_all(plaintext, compress_level as i32).context("zstd compress failed")?,
        ))
    } else {
        None
    };
    let flags = if compressed.is_some() { Flags::COMPRESSED } else { Flags::from_bits_truncate(0) };
    let payload_after_comp: &[u8] = compressed.as_deref().map(Vec::as_slice).unwrap_or(plaintext);

    // encrypt (AES-GCM encrypts its own copy in place, so it holds
    // ciphertext, not plaintext, by the time it is returned)
    let enc = crypto::encrypt_aes_gcm_scrypt(payload_after_comp, passphrase)
        .context("encrypt failed")?;

    // build header
    let header = Header {
        magic: MAGIC,
        version: 1,
        cipher: Cipher::Aes256Gcm as u8,
        flags,
        nonce: enc.nonce,
        salt: enc.salt, // assuming your Encrypted carries salt used for KDF
        payload_len: enc.ciphertext_and_tag.len() as u64,
        // Both CRC fields are deliberately zero. The header is stored
        // unencrypted, so a CRC of the (compressed) plaintext here would let
        // anyone holding the image test plaintext guesses without the
        // passphrase. No reader has ever validated these fields (integrity
        // comes from the AES-GCM tag), so writing zero keeps the 14-byte v1
        // layout and stays readable by old and new readers alike.
        meta_crc32: 0,
        len: (enc.ciphertext_and_tag.len() as u32),
        crc32: 0,
    };

    let header_bytes = header.to_bytes();

    dprintln!("HIDE payload len: {}", payload_after_comp.len());
    dprintln!("HIDE header_bytes.len = {}", header_bytes.len());
    dprintln!("HIDE nonce: {:02x?}", enc.nonce);
    dprintln!("HIDE  salt: {:02x?}", enc.salt);
    dprintln!("HIDE  ct+tag len: {}", enc.ciphertext_and_tag.len());

    // compute capacity
    // capacity check still based on width*height*2 bits:
    let (w, h) = rgba.dimensions();
    let pixels = (w as u64) * (h as u64);
    let capacity_bytes = (pixels * 2) / 8;
    let needed = header_bytes.len() + 12 + 16 + enc.ciphertext_and_tag.len();
    if (needed as u64) > capacity_bytes {
        anyhow::bail!("payload+header too large: need {} bytes, capacity {}", needed, capacity_bytes);
    }

    // build stream [header | nonce | salt | ct||tag]
    let mut to_embed = Vec::with_capacity(needed);
    to_embed.extend_from_slice(&header_bytes);
    to_embed.extend_from_slice(&enc.nonce);
    to_embed.extend_from_slice(&enc.salt);
    to_embed.extend_from_slice(&enc.ciphertext_and_tag);

    // embed into buffer
    let bitstream = bytes_to_bits(&to_embed);
    embed_bits_into_rgba8(rgba, &bitstream)?;

    Ok(())
}

/* ---------------- Shared in-memory extract pipeline ---------------- */

/// Extract the embedded stream from an RGBA8 buffer, decrypt it, and decompress
/// if the compression flag is set. Performs no filesystem access.
///
/// This is the shared core used by `reveal_file` and `extract_and_decrypt_png`.
fn extract_payload_from_rgba8(
    rgba: &ImageBuffer<Rgba<u8>, Vec<u8>>,
    passphrase: &[u8],
) -> Result<Vec<u8>> {
    const HEADER_BYTES: usize = 14;
    const NONCE_BYTES: usize  = 12;
    const SALT_BYTES: usize   = 16;

    // 1) header
    let header_raw = extract_bytes_from_rgba8(rgba, 0, HEADER_BYTES);
    if header_raw.len() < HEADER_BYTES {
        anyhow::bail!("stego image too small to contain header");
    }
    let header = Header::from_bytes(&header_raw[..HEADER_BYTES]).context("invalid header")?;
    if header.magic != MAGIC { anyhow::bail!("bad magic in header"); }

    let ct_len = header.len as usize;

    // Sanity check: declared ciphertext length must fit in the image.
    // Prevents huge allocations / panics from a corrupt header.
    let (w, h) = rgba.dimensions();
    let capacity_bytes = ((w as u64) * (h as u64) * 2) / 8;
    let overhead = (HEADER_BYTES + NONCE_BYTES + SALT_BYTES) as u64;
    let max_ct_len = capacity_bytes.saturating_sub(overhead);
    if (ct_len as u64) > max_ct_len {
        anyhow::bail!(
            "declared ciphertext length {} exceeds image capacity {}",
            ct_len,
            max_ct_len
        );
    }

    // 2) nonce, salt, ct using absolute byte offsets
    let nonce_raw = extract_bytes_from_rgba8(rgba, HEADER_BYTES, NONCE_BYTES);
    if nonce_raw.len() < NONCE_BYTES {
        anyhow::bail!("stego image too small to contain nonce");
    }
    let nonce = <[u8; NONCE_BYTES]>::try_from(&nonce_raw[..NONCE_BYTES])
        .map_err(|_| anyhow::anyhow!("invalid nonce length"))?;

    let salt_raw = extract_bytes_from_rgba8(rgba, HEADER_BYTES + NONCE_BYTES, SALT_BYTES);
    if salt_raw.len() < SALT_BYTES {
        anyhow::bail!("stego image too small to contain salt");
    }
    let salt = <[u8; SALT_BYTES]>::try_from(&salt_raw[..SALT_BYTES])
        .map_err(|_| anyhow::anyhow!("invalid salt length"))?;

    let ct = extract_bytes_from_rgba8(rgba, HEADER_BYTES + NONCE_BYTES + SALT_BYTES, ct_len);
    if ct.len() < ct_len {
        anyhow::bail!("stego image too small to contain ciphertext");
    }

    // (optional) debug to confirm match
    dprintln!("REVEAL nonce: {:02x?}", nonce);
    dprintln!("REVEAL  salt: {:02x?}", salt);
    dprintln!("REVEAL  ct+tag len: {}", ct.len());

    // 3) Decrypt
    let encrypted = crate::crypto::Encrypted { nonce, salt, ciphertext_and_tag: ct };
    // Decrypted plaintext is held in `Zeroizing` so that every early
    // return (e.g. a failed decompression, which an attacker can force by
    // flipping the unauthenticated compression flag) wipes it.
    let mut pt = Zeroizing::new(
        crate::crypto::decrypt_aes_gcm_scrypt(&encrypted, passphrase)
            .context("decrypt failed (bad passphrase or corrupted data)")?,
    );

    // 4) Decompress if the compression flag is set (the compressed
    //    plaintext is wiped when `pt` is replaced)
    const FLAG_COMPRESSED: u8 = 0b0000_0010;
    if (header.flags & FLAG_COMPRESSED) != 0 {
        pt = Zeroizing::new(zstd::stream::decode_all(&pt[..]).context("zstd decompress failed")?);
    }

    // Hand the buffer to the caller without copying it.
    Ok(std::mem::take(&mut *pt))
}

/* ---------------- Messages vs. credential vaults ---------------- */

/// Error returned by the *message* Hide/Reveal functions when a payload is
/// a StegoPlus credential vault (Phase 3F).
///
/// A vault image decrypts, with its master passphrase, like any hidden
/// message, but its plaintext is the serialized vault (`VLT1`): every
/// service, username, password and note. The message functions refuse it
/// instead of returning or writing it, so a vault is never dumped as a
/// "revealed message". Open vaults with the vault API
/// ([`crate::vault::VaultSession`]) instead.
///
/// Callers can detect it with `err.downcast_ref::<CredentialVaultPayload>()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialVaultPayload;

impl std::fmt::Display for CredentialVaultPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "this image holds a StegoPlus password vault, not a hidden message; \
             open it as a vault instead (nothing was revealed or written)",
        )
    }
}

impl std::error::Error for CredentialVaultPayload {}

/// True if a decrypted payload is a StegoPlus credential vault: the
/// `VLT1` magic followed by the high byte (0) of its big-endian format
/// version. Only meaningful after authenticated decryption (AES-GCM has
/// verified the payload), as in the functions below. Text messages never
/// contain a NUL byte, so ordinary messages are not affected; a message
/// that merely starts with the text "VLT1" is not a vault.
pub fn is_credential_vault_payload(plaintext: &[u8]) -> bool {
    plaintext.len() >= 5 && plaintext[..4] == crate::vault::VAULT_MAGIC && plaintext[4] == 0
}

/// Wipes and refuses a vault payload; passes any other payload through.
fn refuse_vault(pt: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>> {
    if is_credential_vault_payload(&pt) {
        // `pt` is wiped on drop.
        return Err(CredentialVaultPayload.into());
    }
    Ok(pt)
}

/// Reveals a hidden *message* from a PNG-encoded stego image, in memory.
/// Fails with [`CredentialVaultPayload`] (after wiping the plaintext) if
/// the image holds a credential vault. Nothing is written to disk.
pub fn reveal_message_png(stego: &[u8], passphrase: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    refuse_vault(Zeroizing::new(extract_and_decrypt_png(stego, passphrase)?))
}

/// Like [`reveal_message_png`], reading the stego image from `stego_path`
/// (any format the `image` crate opens, e.g. PNG or BMP). Nothing is
/// written to disk.
pub fn reveal_message_from_path(stego_path: &Path, passphrase: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let rgba = image::open(stego_path)
        .with_context(|| format!("Failed to open image: {}", stego_path.display()))?
        .to_rgba8();
    refuse_vault(Zeroizing::new(extract_payload_from_rgba8(&rgba, passphrase)?))
}

/* ---------------- Public API: hide / reveal ---------------- */

/// Hides the *message* in `payload_file` (see [`hide_bytes`]).
pub fn hide_file(
    cover_path: &Path,
    out_path: &Path,
    passphrase: &[u8],
    payload_file: &Path,
    compress_level: i32, // 0 = off, else 0..=21 zstd
) -> Result<()> {
    let plaintext = Zeroizing::new(
        fs::read(payload_file).with_context(|| format!("Failed to read payload: {}", payload_file.display()))?,
    );
    hide_bytes(cover_path, out_path, passphrase, &plaintext, compress_level)
}

/// Hides the *message* `payload` in the cover at `cover_path` and saves the
/// stego image to `out_path`. The payload stays in memory (no temp file).
/// A payload that is a serialized credential vault is refused with
/// [`CredentialVaultPayload`]: vaults are created with the vault API.
pub fn hide_bytes(
    cover_path: &Path,
    out_path: &Path,
    passphrase: &[u8],
    payload: &[u8],
    compress_level: i32, // 0 = off, else 0..=21 zstd
) -> Result<()> {
    if is_credential_vault_payload(payload) {
        return Err(CredentialVaultPayload.into());
    }
    // load cover as RGBA8 buffer
    let mut rgba = image::open(cover_path)
        .with_context(|| format!("Failed to open cover: {}", cover_path.display()))?
        .to_rgba8();

    // compress + encrypt + header + capacity check + embed (in-memory)
    embed_payload_into_rgba8(&mut rgba, payload, passphrase, compress_level)?;

    // save from RGBA8 buffer
    image::DynamicImage::ImageRgba8(rgba).save(out_path)
        .with_context(|| format!("Failed to save stego image: {}", out_path.display()))?;
    Ok(())
}

/// Reveals a hidden *message* and writes it to `out_path` (the user asked
/// for this file). The payload is decrypted and checked in memory first:
/// a credential vault is refused with [`CredentialVaultPayload`] before
/// `out_path` is created, as is a wrong passphrase or damaged image. If
/// writing a new file fails part-way, the partial file is removed (best
/// effort; a file that already existed is never removed).
pub fn reveal_file(
    stego_path: &Path,
    passphrase: &[u8],
    out_path: &Path,
) -> Result<()> {
    let pt = reveal_message_from_path(stego_path, passphrase)?;
    let existed = fs::symlink_metadata(out_path).is_ok();
    if let Err(e) = fs::write(out_path, &pt[..]) {
        if !existed {
            let _ = fs::remove_file(out_path);
        }
        return Err(anyhow::Error::new(e).context(format!("Failed to write {}", out_path.display())));
    }
    Ok(())
}

/* ---------------- Public in-memory PNG API ---------------- */

/// Encrypt and embed `payload` into the PNG-encoded `cover`, returning the
/// resulting stego PNG bytes. Uses compression level 0 (no compression).
pub fn encrypt_and_embed_png(
    cover: &[u8],
    payload: &[u8],
    passphrase: &[u8],
) -> Result<Vec<u8>> {
    let mut rgba = image::load_from_memory(cover)
        .context("Failed to decode cover PNG")?
        .to_rgba8();

    embed_payload_into_rgba8(&mut rgba, payload, passphrase, 0)?;

    let mut cursor = Cursor::new(Vec::new());
    DynamicImage::ImageRgba8(rgba)
        .write_to(&mut cursor, image::ImageFormat::Png)
        .context("Failed to encode stego PNG")?;
    Ok(cursor.into_inner())
}

/// Extract and decrypt the payload from a PNG-encoded stego image.
pub fn extract_and_decrypt_png(stego: &[u8], passphrase: &[u8]) -> Result<Vec<u8>> {
    let rgba = image::load_from_memory(stego)
        .context("Failed to decode stego PNG")?
        .to_rgba8();
    extract_payload_from_rgba8(&rgba, passphrase)
}

/* ---------------- Tests ---------------- */

#[cfg(test)]
mod tests {
    use super::*;

    fn make_cover_png(width: u32, height: u32) -> Vec<u8> {
        let img: ImageBuffer<Rgba<u8>, Vec<u8>> = ImageBuffer::from_fn(width, height, |x, y| {
            Rgba([
                (x % 256) as u8,
                (y % 256) as u8,
                (x.wrapping_add(y) % 256) as u8,
                255,
            ])
        });
        let mut cursor = Cursor::new(Vec::new());
        DynamicImage::ImageRgba8(img)
            .write_to(&mut cursor, image::ImageFormat::Png)
            .expect("encode cover png");
        cursor.into_inner()
    }

    fn temp_path(tag: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        p.push(format!("stegoplus_test_{}_{}_{}", pid, nanos, tag));
        p
    }

    #[test]
    fn in_memory_hide_reveal_roundtrip() {
        let cover = make_cover_png(64, 64);
        let payload = b"hello in-memory world";
        let pass = b"correct horse battery staple";

        let stego = encrypt_and_embed_png(&cover, payload, pass).expect("embed");
        let recovered = extract_and_decrypt_png(&stego, pass).expect("extract");
        assert_eq!(recovered, payload);
    }

    #[test]
    fn hide_file_then_in_memory_reveal() {
        let cover = make_cover_png(64, 64);
        let payload = b"file-to-memory payload";
        let pass = b"passphrase";

        let cover_path = temp_path("cover.png");
        let stego_path = temp_path("stego.png");
        let payload_path = temp_path("payload.bin");

        std::fs::write(&cover_path, &cover).unwrap();
        std::fs::write(&payload_path, payload).unwrap();

        hide_file(&cover_path, &stego_path, pass, &payload_path, 0).expect("hide_file");

        let stego_bytes = std::fs::read(&stego_path).unwrap();
        let recovered = extract_and_decrypt_png(&stego_bytes, pass).expect("extract");
        assert_eq!(recovered, payload);

        let _ = std::fs::remove_file(&cover_path);
        let _ = std::fs::remove_file(&stego_path);
        let _ = std::fs::remove_file(&payload_path);
    }

    #[test]
    fn in_memory_hide_then_reveal_file() {
        let cover = make_cover_png(64, 64);
        let payload = b"memory-to-file payload";
        let pass = b"passphrase";

        let stego = encrypt_and_embed_png(&cover, payload, pass).expect("embed");

        let stego_path = temp_path("stego2.png");
        let out_path = temp_path("out.bin");
        std::fs::write(&stego_path, &stego).unwrap();

        reveal_file(&stego_path, pass, &out_path).expect("reveal_file");
        let recovered = std::fs::read(&out_path).unwrap();
        assert_eq!(recovered, payload);

        let _ = std::fs::remove_file(&stego_path);
        let _ = std::fs::remove_file(&out_path);
    }

    #[test]
    fn wrong_passphrase_errors() {
        let cover = make_cover_png(64, 64);
        let payload = b"secret payload";
        let stego = encrypt_and_embed_png(&cover, payload, b"pass1").expect("embed");
        let result = extract_and_decrypt_png(&stego, b"pass2");
        assert!(result.is_err(), "expected error with wrong passphrase");
    }

    #[test]
    fn invalid_png_errors() {
        let result = extract_and_decrypt_png(b"this is not a png", b"pass");
        assert!(result.is_err(), "expected error for invalid PNG");
    }

    /* ---- Review follow-up regression tests ---- */

    const FLAG_COMPRESSED_BIT: u8 = 0b0000_0010;

    fn cover_rgba(width: u32, height: u32) -> ImageBuffer<Rgba<u8>, Vec<u8>> {
        let png = make_cover_png(width, height);
        image::load_from_memory(&png).expect("decode cover").to_rgba8()
    }

    fn encode_png(rgba: ImageBuffer<Rgba<u8>, Vec<u8>>) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        DynamicImage::ImageRgba8(rgba)
            .write_to(&mut cursor, image::ImageFormat::Png)
            .expect("encode png");
        cursor.into_inner()
    }

    /// Raw 14-byte header in the on-image layout:
    /// magic(4) | version(1) | flags(1) | len(u32 BE) | crc32(u32 BE)
    fn raw_header(len: u32) -> [u8; 14] {
        let mut h = [0u8; 14];
        h[0..4].copy_from_slice(&MAGIC);
        h[4] = 1;
        h[5] = 0;
        h[6..10].copy_from_slice(&len.to_be_bytes());
        h
    }

    /// Build a PNG whose LSB stream begins with `prefix` and is otherwise the
    /// untouched cover.
    fn png_with_embedded_prefix(width: u32, height: u32, prefix: &[u8]) -> Vec<u8> {
        let mut rgba = cover_rgba(width, height);
        embed_bits_into_rgba8(&mut rgba, &bytes_to_bits(prefix)).expect("embed prefix");
        encode_png(rgba)
    }

    /// Run extraction under catch_unwind so a panic is reported as a distinct
    /// failure rather than being confused with an Err.
    fn extract_no_panic(stego: &[u8], pass: &[u8]) -> Result<Vec<u8>> {
        std::panic::catch_unwind(|| extract_and_decrypt_png(stego, pass))
            .expect("extract_and_decrypt_png panicked")
    }

    #[test]
    fn hide_file_compressed_level6_then_in_memory_reveal() {
        // Desktop and CLI call hide_file(..., 6); exercise that exact path.
        let cover = make_cover_png(64, 64); // capacity 1024 bytes
        let payload: Vec<u8> = b"StegoPlus compressed payload line. "
            .iter()
            .copied()
            .cycle()
            .take(4096) // larger than capacity: only fits if compression ran
            .collect();
        let pass = b"level six passphrase";

        let cover_path = temp_path("cover_l6.png");
        let stego_path = temp_path("stego_l6.png");
        let payload_path = temp_path("payload_l6.bin");
        let out_path = temp_path("out_l6.bin");

        std::fs::write(&cover_path, &cover).unwrap();
        std::fs::write(&payload_path, &payload).unwrap();

        hide_file(&cover_path, &stego_path, pass, &payload_path, 6).expect("hide_file level 6");
        let stego_bytes = std::fs::read(&stego_path).unwrap();

        // Confirm the compressed flag really is set in the embedded header,
        // so the zstd branch of the extractor is exercised.
        let rgba = image::load_from_memory(&stego_bytes).unwrap().to_rgba8();
        let hdr = extract_bytes_from_rgba8(&rgba, 0, 14);
        assert_eq!(&hdr[0..4], &MAGIC);
        assert_ne!(hdr[5] & FLAG_COMPRESSED_BIT, 0, "compressed flag not set");

        let recovered = extract_and_decrypt_png(&stego_bytes, pass).expect("extract");
        assert_eq!(recovered, payload);

        // Parity: the desktop reveal path must recover the same bytes.
        reveal_file(&stego_path, pass, &out_path).expect("reveal_file");
        assert_eq!(std::fs::read(&out_path).unwrap(), payload);

        for p in [&cover_path, &stego_path, &payload_path, &out_path] {
            let _ = std::fs::remove_file(p);
        }
    }

    #[test]
    fn too_small_image_errors_without_panic() {
        // Plain covers too small for header/nonce/salt (capacity < 42 bytes).
        for (w, h) in [(1u32, 1u32), (4, 4), (8, 8), (12, 12)] {
            let png = make_cover_png(w, h);
            let r = extract_no_panic(&png, b"pass");
            assert!(r.is_err(), "{w}x{h}: expected error");
        }

        // Valid magic + len=0 in an 8x8 image (16 bytes capacity): header
        // parses and passes the capacity check, but nonce/salt are truncated.
        // The pre-refactor reveal_file panicked here via .unwrap().
        let png = png_with_embedded_prefix(8, 8, &raw_header(0));
        let err = extract_no_panic(&png, b"pass").expect_err("expected error");
        assert!(
            format!("{err:#}").contains("too small"),
            "unexpected error: {err:#}"
        );

        // Same through the file-based desktop path.
        let stego_path = temp_path("tiny_stego.png");
        let out_path = temp_path("tiny_out.bin");
        std::fs::write(&stego_path, &png).unwrap();
        let r = std::panic::catch_unwind(|| reveal_file(&stego_path, b"pass", &out_path))
            .expect("reveal_file panicked");
        assert!(r.is_err());
        assert!(!out_path.exists(), "no output should be written on failure");
        let _ = std::fs::remove_file(&stego_path);

        // Embedding into a too-small cover must also fail cleanly.
        let r = std::panic::catch_unwind(|| {
            encrypt_and_embed_png(&make_cover_png(4, 4), b"x", b"pass")
        })
        .expect("encrypt_and_embed_png panicked");
        assert!(r.is_err());
    }

    #[test]
    fn oversized_ciphertext_length_rejected() {
        // 64x64 -> capacity 1024 bytes; overhead 42 -> max ct len 982.
        let (w, h) = (64u32, 64u32);
        let max_ct: u32 = ((w * h * 2) / 8) - 42;

        for len in [max_ct + 1, max_ct + 1000, u32::MAX] {
            let png = png_with_embedded_prefix(w, h, &raw_header(len));
            let err = extract_no_panic(&png, b"pass").expect_err("expected error");
            assert!(
                format!("{err:#}").contains("exceeds image capacity"),
                "len={len}: unexpected error: {err:#}"
            );
        }

        // Boundary: exactly max_ct is allowed by the capacity check and must
        // fail later at authentication, not at the size check.
        let png = png_with_embedded_prefix(w, h, &raw_header(max_ct));
        let err = extract_no_panic(&png, b"pass").expect_err("expected error");
        let msg = format!("{err:#}");
        assert!(!msg.contains("exceeds image capacity"), "boundary rejected: {msg}");
        assert!(msg.contains("decrypt failed"), "unexpected error: {msg}");
    }

    /* ---- Header checksum remediation (Phase 3C hardening) ---- */

    /// Legacy image produced by the pre-fix writer (baseline 9a5af93):
    /// header CRC = crc32(plaintext). Synthetic payload and passphrase.
    const LEGACY_V1_MESSAGE_PNG: &[u8] = include_bytes!("../testdata/legacy_v1_message.png");
    const LEGACY_PASS: &[u8] = b"legacy-fixture-passphrase";
    const LEGACY_MESSAGE: &[u8] = b"legacy v1 synthetic message";

    fn header_of(png: &[u8]) -> Header {
        let rgba = image::load_from_memory(png).expect("decode").to_rgba8();
        Header::from_bytes(&extract_bytes_from_rgba8(&rgba, 0, 14)).expect("header")
    }

    #[test]
    fn new_images_store_zero_crc_in_header() {
        let cover = make_cover_png(64, 64);
        for payload in [&b"some plaintext"[..], b"", &[0xAB; 300][..]] {
            let stego = encrypt_and_embed_png(&cover, payload, b"pass").expect("embed");
            let h = header_of(&stego);
            assert_eq!(h.crc32, 0, "header CRC must not be derived from plaintext");
            if !payload.is_empty() {
                assert_ne!(Header::crc32(payload), 0, "sanity: a plaintext CRC would be non-zero");
            }
            assert_eq!(extract_and_decrypt_png(&stego, b"pass").unwrap(), payload);
        }
    }

    #[test]
    fn compressed_path_also_stores_zero_crc() {
        let mut rgba = cover_rgba(64, 64);
        embed_payload_into_rgba8(&mut rgba, &[b'z'; 400], b"pass", 6).expect("embed");
        let png = encode_png(rgba);
        assert_eq!(header_of(&png).crc32, 0);
        assert_eq!(extract_and_decrypt_png(&png, b"pass").unwrap(), vec![b'z'; 400]);
    }

    #[test]
    fn forced_compression_flag_on_uncompressed_payload_fails_cleanly() {
        // The flag byte is outside the AEAD, so an attacker can set it. The
        // decrypted (uncompressed) plaintext then fails zstd decoding; this
        // must surface as an error (and the buffer is wiped on that path).
        let stego = encrypt_and_embed_png(&make_cover_png(64, 64), b"not zstd data", b"pass").unwrap();
        let mut rgba = image::load_from_memory(&stego).unwrap().to_rgba8();
        let mut header = extract_bytes_from_rgba8(&rgba, 0, 14);
        header[5] |= 0b0000_0010;
        embed_bits_into_rgba8(&mut rgba, &bytes_to_bits(&header)).unwrap();
        let err = extract_no_panic(&encode_png(rgba), b"pass").expect_err("must fail");
        assert!(format!("{err:#}").contains("zstd decompress failed"), "{err:#}");
    }

    #[test]
    fn legacy_v1_image_with_plaintext_crc_remains_readable() {
        // Prove the fixture really is legacy-format (CRC of plaintext)...
        let h = header_of(LEGACY_V1_MESSAGE_PNG);
        assert_eq!(h.version, 1);
        assert_eq!(h.crc32, Header::crc32(LEGACY_MESSAGE));
        // ...and that the current reader still opens it.
        assert_eq!(extract_and_decrypt_png(LEGACY_V1_MESSAGE_PNG, LEGACY_PASS).unwrap(), LEGACY_MESSAGE);
        assert!(extract_and_decrypt_png(LEGACY_V1_MESSAGE_PNG, b"wrong").is_err());
    }
}

#[cfg(test)]
#[path = "stego_message_tests.rs"]
mod message_tests;
