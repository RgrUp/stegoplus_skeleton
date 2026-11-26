//! Integration tests for [`super::image`] (`embed_vault`/`open_vault`).
//! All credentials and passphrases here are synthetic test fixtures.

use rand::rngs::StdRng;
use rand::SeedableRng;

use super::image::{embed_vault, open_vault, VaultImageError};
use super::*;

fn make_cover_png(width: u32, height: u32) -> Vec<u8> {
    // `::image` (not `image`): this file's `use super::*` also pulls in
    // the sibling `vault::image` module, which would otherwise shadow
    // the `image` crate name.
    use ::image::{DynamicImage, ImageBuffer, Rgba};
    use std::io::Cursor;

    let img: ImageBuffer<Rgba<u8>, Vec<u8>> = ImageBuffer::from_fn(width, height, |x, y| {
        Rgba([(x % 256) as u8, (y % 256) as u8, (x.wrapping_add(y) % 256) as u8, 255])
    });
    let mut cursor = Cursor::new(Vec::new());
    DynamicImage::ImageRgba8(img)
        .write_to(&mut cursor, ::image::ImageFormat::Png)
        .expect("encode cover png");
    cursor.into_inner()
}

/// A cover large enough to hold a handful of ordinary credentials.
fn roomy_cover() -> Vec<u8> {
    make_cover_png(256, 256)
}

fn assert_vaults_equal(a: &Vault, b: &Vault) {
    assert_eq!(a.len(), b.len());
    for cred in a.iter() {
        let other = b.get(cred.id()).expect("id present in both vaults");
        assert_eq!(cred, other);
    }
}

fn vault_with_fixtures(n: usize) -> Vault {
    // Deterministic ids (via a seeded RNG), independent of the
    // non-deterministic encryption nonce/salt used later by embed_vault.
    let mut vault = Vault::new();
    let mut rng = StdRng::seed_from_u64(12345);
    for i in 0..n {
        vault
            .add_credential_with_rng(
                format!("service-{i}"),
                format!("user-{i}"),
                format!("pw-{i}-S3cret!"),
                Some(format!("https://example.com/{i}")),
                Some(format!("note {i}")),
                &mut rng,
            )
            .unwrap();
    }
    vault
}

// ---------------------------------------------------------------------
// Round trips
// ---------------------------------------------------------------------

#[test]
fn empty_vault_roundtrips_through_an_image() {
    let vault = Vault::new();
    let cover = roomy_cover();
    let pass = b"synthetic-test-passphrase-1";

    let stego = embed_vault(&vault, &cover, pass).expect("embed");
    let recovered = open_vault(&stego, pass).expect("open");

    assert!(recovered.is_empty());
    assert_eq!(recovered.len(), 0);
}

#[test]
fn multiple_credentials_roundtrip_exactly() {
    let vault = vault_with_fixtures(8);
    let cover = roomy_cover();
    let pass = b"synthetic-test-passphrase-2";

    let stego = embed_vault(&vault, &cover, pass).expect("embed");
    let recovered = open_vault(&stego, pass).expect("open");

    assert_vaults_equal(&vault, &recovered);
}

#[test]
fn roundtrip_preserves_every_field_including_timestamps() {
    let mut vault = Vault::new();
    let id = vault
        .add_credential(
            "github",
            "octocat",
            "correct-horse-battery-staple",
            Some("https://github.com".into()),
            Some("work account, 2FA on".into()),
        )
        .unwrap();
    let before = vault.get(id).unwrap();
    let (service, username, password, url, notes, updated_at) =
        (before.service().to_string(), before.username().to_string(), before.password().to_string(), before.url().map(str::to_string), before.notes().map(str::to_string), before.updated_at());

    let cover = roomy_cover();
    let pass = b"synthetic-test-passphrase-3";
    let stego = embed_vault(&vault, &cover, pass).expect("embed");
    let recovered = open_vault(&stego, pass).expect("open");

    let after = recovered.get(id).expect("same id recovered");
    assert_eq!(after.id(), id);
    assert_eq!(after.service(), service);
    assert_eq!(after.username(), username);
    assert_eq!(after.password(), password);
    assert_eq!(after.url(), url.as_deref());
    assert_eq!(after.notes(), notes.as_deref());
    assert_eq!(after.updated_at(), updated_at);
}

#[test]
fn generated_28_char_password_survives_roundtrip_unchanged() {
    let generated = crate::generators::generate_password_default().expect("generate password");
    assert_eq!(generated.chars().count(), 28, "sanity check on the generator itself");

    let mut vault = Vault::new();
    let id = vault.add_credential("svc", "user", generated.clone(), None, None).unwrap();

    let cover = roomy_cover();
    let pass = b"synthetic-test-passphrase-4";
    let stego = embed_vault(&vault, &cover, pass).expect("embed");
    let recovered = open_vault(&stego, pass).expect("open");

    assert_eq!(recovered.get(id).unwrap().password(), generated);
}

#[test]
fn unicode_credentials_and_notes_roundtrip() {
    let mut vault = Vault::new();
    let service = "日本語サービス 👍 café";
    let username = "üser_наме";
    let notes = "emoji 🔐🔑, CJK 漢字, combining é, newline:\nend";
    let id = vault.add_credential(service, username, "pw", None, Some(notes.into())).unwrap();

    let cover = roomy_cover();
    let pass = "pässwörd 🔑".as_bytes();
    let stego = embed_vault(&vault, &cover, pass).expect("embed");
    let recovered = open_vault(&stego, pass).expect("open");

    let cred = recovered.get(id).unwrap();
    assert_eq!(cred.service(), service);
    assert_eq!(cred.username(), username);
    assert_eq!(cred.notes(), Some(notes));
}

// ---------------------------------------------------------------------
// Failure modes
// ---------------------------------------------------------------------

#[test]
fn wrong_master_passphrase_fails() {
    let vault = vault_with_fixtures(2);
    let cover = roomy_cover();
    let stego = embed_vault(&vault, &cover, b"right-passphrase").expect("embed");

    let result = open_vault(&stego, b"wrong-passphrase");
    assert!(matches!(&result, Err(VaultImageError::ExtractFailed(_))), "expected ExtractFailed, got {result:?}");
}

#[test]
fn corrupted_encrypted_image_fails() {
    let vault = vault_with_fixtures(2);
    let cover = roomy_cover();
    let pass = b"synthetic-test-passphrase-5";
    let mut stego = embed_vault(&vault, &cover, pass).expect("embed");

    // Flip bytes well past the PNG signature/IHDR, inside the pixel data
    // that carries the embedded ciphertext, so the image still decodes
    // as a PNG but the recovered plaintext fails authentication.
    let flip_at = stego.len() / 2;
    for b in &mut stego[flip_at..flip_at + 32] {
        *b ^= 0xFF;
    }

    let result = open_vault(&stego, pass);
    assert!(result.is_err(), "expected an error for a corrupted image");

    // Non-PNG garbage must also fail, not panic.
    let result2 = open_vault(b"this is not a png at all", pass);
    assert!(matches!(result2, Err(VaultImageError::ExtractFailed(_))));
}

#[test]
fn non_vault_plaintext_in_a_valid_image_is_rejected_as_invalid_vault() {
    let cover = roomy_cover();
    let pass = b"synthetic-test-passphrase-6";

    // Embed an arbitrary StegoPlus message directly through the existing
    // stego API (bypassing embed_vault), so decryption succeeds but the
    // recovered plaintext is not a VLT1 blob.
    let stego = crate::stego::encrypt_and_embed_png(&cover, b"just a regular hidden message, not a vault", pass)
        .expect("embed plain message");

    let result = open_vault(&stego, pass);
    match result {
        Err(VaultImageError::Deserialize(VaultError::BadMagic)) => {}
        other => panic!("expected Deserialize(BadMagic), got {other:?}"),
    }
}

#[test]
fn insufficient_cover_capacity_fails_safely() {
    let vault = vault_with_fixtures(1);
    let tiny_cover = make_cover_png(4, 4); // far too small for header+nonce+salt+ciphertext
    let pass = b"synthetic-test-passphrase-7";

    let result = embed_vault(&vault, &tiny_cover, pass);
    assert!(matches!(&result, Err(VaultImageError::EmbedFailed(_))), "expected EmbedFailed, got {result:?}");
}

#[test]
fn oversized_field_fails_at_serialize_not_at_embed() {
    let mut vault = Vault::new();
    let oversized_notes = "x".repeat(MAX_FIELD_LEN + 1);
    vault.add_credential("svc", "user", "pw", None, Some(oversized_notes)).unwrap();

    let cover = roomy_cover();
    let result = embed_vault(&vault, &cover, b"pass");
    assert!(matches!(&result, Err(VaultImageError::Serialize(VaultError::FieldTooLarge { .. }))), "unexpected: {result:?}");
}

#[test]
fn empty_master_passphrase_is_rejected_on_embed() {
    let vault = vault_with_fixtures(1);
    let cover = roomy_cover();
    let result = embed_vault(&vault, &cover, b"");
    assert!(matches!(&result, Err(VaultImageError::EmptyPassphrase)), "unexpected: {result:?}");
}

// ---------------------------------------------------------------------
// Non-mutation and lower-level compatibility
// ---------------------------------------------------------------------

#[test]
fn embed_does_not_modify_the_vault_or_the_cover_bytes() {
    let vault = vault_with_fixtures(3);
    let cover = roomy_cover();
    let cover_before = cover.clone();
    let vault_snapshot = {
        // Independent copy of the vault's visible state for comparison.
        let mut copy = Vault::new();
        for cred in vault.iter() {
            copy.insert_decoded(Credential::from_parts(
                cred.id(),
                cred.service().to_string(),
                cred.username().to_string(),
                cred.password().to_string(),
                cred.url().map(str::to_string),
                cred.notes().map(str::to_string),
                cred.updated_at(),
            ))
            .unwrap();
        }
        copy
    };

    let _stego = embed_vault(&vault, &cover, b"synthetic-test-passphrase-8").expect("embed");

    assert_eq!(cover, cover_before, "embed_vault must not modify the cover image bytes");
    assert_vaults_equal(&vault, &vault_snapshot);
}

// ---------------------------------------------------------------------
// Header checksum remediation / embedded-stream confidentiality
// ---------------------------------------------------------------------

/// Reads the first `n` bytes of the LSB stream (R then B channel, row
/// major) exactly as `stego` embeds it, independently of `stego`'s own
/// helpers.
fn lsb_stream(png: &[u8], n: usize) -> Vec<u8> {
    let rgba = ::image::load_from_memory(png).unwrap().to_rgba8();
    let mut bits = Vec::with_capacity(n * 8);
    'outer: for px in rgba.pixels() {
        for ch in [0usize, 2] {
            bits.push(px.0[ch] & 1);
            if bits.len() == n * 8 {
                break 'outer;
            }
        }
    }
    bits.chunks(8).map(|c| c.iter().fold(0u8, |acc, b| (acc << 1) | b)).collect()
}

#[test]
fn new_vault_image_header_has_zero_crc_and_no_plaintext_in_stream() {
    let vault = vault_with_fixtures(3);
    let plaintext = serialize(&vault).unwrap();
    let stego = embed_vault(&vault, &roomy_cover(), b"synthetic-test-passphrase-c").unwrap();

    let stream = lsb_stream(&stego, 14 + 12 + 16 + plaintext.len() + 16);
    assert_eq!(&stream[0..4], b"STG+");
    assert_eq!(&stream[10..14], &[0, 0, 0, 0], "header CRC must be zero");
    assert_ne!(crate::header::Header::crc32(&plaintext), 0);

    for needle in [&VAULT_MAGIC[..], b"pw-0-S3cret!", b"service-1", b"note 2"] {
        assert!(
            !stream.windows(needle.len()).any(|w| w == needle),
            "embedded stream contains plaintext {:?}",
            String::from_utf8_lossy(needle)
        );
    }
}

#[test]
fn legacy_v1_vault_image_with_plaintext_crc_still_opens() {
    // Produced by the pre-fix writer at baseline 9a5af93 (synthetic data).
    const LEGACY: &[u8] = include_bytes!("../../testdata/legacy_v1_vault.png");
    const PASS: &[u8] = b"legacy-fixture-passphrase";

    let vault = open_vault(LEGACY, PASS).expect("legacy vault opens");
    assert_eq!(vault.len(), 2);
    let mut creds: Vec<_> = vault.iter().collect();
    creds.sort_by(|a, b| a.service().cmp(b.service()));
    assert_eq!(
        (creds[0].service(), creds[0].username(), creds[0].password()),
        ("legacy-service-a", "legacy-user-a", "legacy-pw-a")
    );
    assert_eq!(creds[0].url(), Some("https://legacy.example.test/a"));
    assert_eq!(creds[0].notes(), Some("legacy note a"));
    assert_eq!(
        (creds[1].service(), creds[1].username(), creds[1].password(), creds[1].url(), creds[1].notes()),
        ("legacy-service-b", "legacy-user-b", "legacy-pw-b", None, None)
    );

    // Confirms the fixture carries the legacy plaintext CRC.
    let plaintext = serialize(&vault).unwrap();
    let header = lsb_stream(LEGACY, 14);
    assert_eq!(&header[10..14], &crate::header::Header::crc32(&plaintext).to_be_bytes());

    assert!(matches!(open_vault(LEGACY, b"wrong"), Err(VaultImageError::ExtractFailed(_))));
}

// ---------------------------------------------------------------------
// Image size limits (hostile dimensions)
// ---------------------------------------------------------------------

/// A syntactically plausible PNG (signature, IHDR with valid CRC, tiny
/// IDAT, IEND) declaring `width`x`height` without the pixel data.
pub(super) fn png_header_only(width: u32, height: u32) -> Vec<u8> {
    fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        let mut crc_input = kind.to_vec();
        crc_input.extend_from_slice(data);
        out.extend_from_slice(&crate::header::Header::crc32(&crc_input).to_be_bytes());
    }
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA, no interlace
    chunk(&mut png, b"IHDR", &ihdr);
    chunk(&mut png, b"IDAT", &[0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01]);
    chunk(&mut png, b"IEND", &[]);
    png
}

#[test]
fn hostile_image_dimensions_are_rejected_before_decoding() {
    let pass = b"synthetic-test-passphrase-d";
    for (w, h) in [(100_000, 100_000), (u32::MAX, u32::MAX), (MAX_IMAGE_DIMENSION + 1, 1), (1, MAX_IMAGE_DIMENSION + 1), (4097, 4097)] {
        let png = png_header_only(w, h);
        match open_vault(&png, pass) {
            Err(VaultImageError::ImageTooLarge { width, height }) => assert_eq!((width, height), (w, h)),
            other => panic!("{w}x{h}: expected ImageTooLarge, got {other:?}"),
        }
        match embed_vault(&Vault::new(), &png, pass) {
            Err(VaultImageError::ImageTooLarge { .. }) => {}
            other => panic!("{w}x{h}: expected ImageTooLarge on embed, got {other:?}"),
        }
    }
}

#[test]
fn real_over_limit_cover_is_rejected_and_limits_allow_normal_sizes() {
    let wide = make_cover_png(MAX_IMAGE_DIMENSION + 1, 1);
    assert!(matches!(
        embed_vault(&vault_with_fixtures(1), &wide, b"pass"),
        Err(VaultImageError::ImageTooLarge { .. })
    ));
    // Exactly at the per-side limit (and well under the pixel limit) is fine.
    let at_limit = make_cover_png(MAX_IMAGE_DIMENSION, 4);
    let stego = embed_vault(&vault_with_fixtures(1), &at_limit, b"pass").expect("at-limit cover accepted");
    assert_eq!(open_vault(&stego, b"pass").unwrap().len(), 1);
    // 4032x3024 (a typical 12 MP phone photo) is under the pixel limit.
    const { assert!((4032u64 * 3024) <= MAX_IMAGE_PIXELS) };
}

#[test]
fn non_png_or_truncated_images_fail_cleanly() {
    for bad in [&b""[..], b"\x89PNG\r\n\x1a\n", b"GIF89a................................", &png_header_only(4, 4)[..20]] {
        assert!(matches!(open_vault(bad, b"pass"), Err(VaultImageError::ExtractFailed(_))));
        assert!(matches!(embed_vault(&Vault::new(), bad, b"pass"), Err(VaultImageError::EmbedFailed(_))));
    }
}

#[test]
fn stego_extract_and_decrypt_png_recovers_the_exact_vlt1_bytes() {
    let vault = vault_with_fixtures(4);
    let cover = roomy_cover();
    let pass = b"synthetic-test-passphrase-9";

    let stego = embed_vault(&vault, &cover, pass).expect("embed");

    // Bypass open_vault and go straight through the lower-level stego
    // API, to prove the embedded payload really is interoperable with
    // the existing extract/decrypt path rather than something private
    // to this module.
    let raw = crate::stego::extract_and_decrypt_png(&stego, pass).expect("extract via stego API directly");
    let expected = serialize(&vault).expect("serialize for comparison");
    assert_eq!(raw, expected);
}
