//! Synthetic cross-platform fixtures (Phase 3F, for Phase 3G testing).
//!
//! `fixtures/portable-vault-v1/` holds a vault photo and an ordinary
//! message photo made with synthetic data only. This test checks, on every
//! run, that the committed files still open with the current reader, so a
//! future change that breaks compatibility with existing vault photos (on
//! any platform) fails here.
//!
//! The files were written once by the ignored generator below:
//! `STEGOPLUS_WRITE_FIXTURES=1 cargo test -p stegoplus_core --test portable_fixtures -- --ignored`

use std::fs;
use std::path::PathBuf;

use stegoplus_core::stego::{reveal_message_png, CredentialVaultPayload};
use stegoplus_core::{Vault, VaultSession};

/// Synthetic, published passphrase: these fixtures protect nothing.
const FIXTURE_PASSPHRASE: &str = "synthetic fixture passphrase never use";
const MESSAGE: &str = "StegoPlus synthetic fixture message (not a vault).";

/// (service, username, password, url, notes).
type Entry = (&'static str, &'static str, &'static str, Option<&'static str>, Option<&'static str>);

/// Synthetic values only.
const ENTRIES: &[Entry] = &[
    (
        "Example Mail",
        "alice@example.invalid",
        "Fixture-Password-1!aA",
        Some("https://mail.example.invalid"),
        None,
    ),
    (
        "Example Bank",
        "alice",
        "Fixture-Password-2@bB",
        None,
        Some("Synthetic note: not a real account."),
    ),
    (
        "Ünïcödé Sërvice",
        "名前",
        "Fixture-Password-3#cC",
        Some("https://unicode.example.invalid"),
        Some("Line 1\nLine 2"),
    ),
];

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/portable-vault-v1")
}

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!(
        "stegoplus-fixture-{tag}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir(&p).unwrap();
    p
}

#[test]
fn committed_fixtures_open_with_the_current_reader() {
    let dir = fixture_dir();
    let vault_bytes = fs::read(dir.join("vault.png")).expect("fixture vault.png");
    let message_bytes = fs::read(dir.join("message.png")).expect("fixture message.png");

    // Open a copy (opening creates a lock file beside the vault; never touch
    // the repository folder).
    let tmp = temp_dir("open");
    let copy = tmp.join("IMG_FIXTURE.png");
    fs::write(&copy, &vault_bytes).unwrap();
    let session =
        VaultSession::open(&copy, FIXTURE_PASSPHRASE.as_bytes()).expect("fixture vault opens");
    assert!(!session.is_from_backup());
    assert_eq!(session.vault().len(), ENTRIES.len());
    for (service, username, password, url, notes) in ENTRIES {
        let summary = session
            .vault()
            .list()
            .into_iter()
            .find(|s| s.service == *service)
            .expect("entry present");
        let cred = session.vault().get(summary.id).unwrap();
        assert_eq!(cred.username(), *username);
        assert_eq!(cred.password(), *password);
        assert_eq!(cred.url(), *url);
        assert_eq!(cred.notes(), *notes);
    }
    // Export is the same bytes as the fixture (lossless portability).
    assert_eq!(session.export_image().unwrap(), vault_bytes);
    drop(session);
    assert!(VaultSession::open(&copy, b"wrong").is_err());
    let _ = fs::remove_dir_all(&tmp);

    // Message Reveal refuses the vault and reveals the ordinary message.
    let err = reveal_message_png(&vault_bytes, FIXTURE_PASSPHRASE.as_bytes()).unwrap_err();
    assert!(err.downcast_ref::<CredentialVaultPayload>().is_some());
    assert_eq!(
        &reveal_message_png(&message_bytes, FIXTURE_PASSPHRASE.as_bytes()).unwrap()[..],
        MESSAGE.as_bytes()
    );
}

#[test]
#[ignore = "writes the committed fixtures; run only to regenerate them"]
fn generate_fixtures() {
    if std::env::var("STEGOPLUS_WRITE_FIXTURES").as_deref() != Ok("1") {
        eprintln!("set STEGOPLUS_WRITE_FIXTURES=1 to write fixtures");
        return;
    }
    use image::{DynamicImage, ImageBuffer, Rgba};
    let img = ImageBuffer::from_fn(520, 520, |x, y| {
        Rgba([
            (40 + x * 180 / 520) as u8,
            (60 + y * 150 / 520) as u8,
            (200 - (x + y) * 120 / 1040) as u8,
            255,
        ])
    });
    let mut cover = std::io::Cursor::new(Vec::new());
    DynamicImage::ImageRgba8(img)
        .write_to(&mut cover, image::ImageFormat::Png)
        .unwrap();
    let cover = cover.into_inner();

    let mut vault = Vault::new();
    for (service, username, password, url, notes) in ENTRIES {
        vault
            .add_credential(
                *service,
                *username,
                *password,
                url.map(str::to_owned),
                notes.map(str::to_owned),
            )
            .unwrap();
    }
    let dir = fixture_dir();
    fs::create_dir_all(&dir).unwrap();
    let vault_png =
        stegoplus_core::embed_vault(&vault, &cover, FIXTURE_PASSPHRASE.as_bytes()).unwrap();
    fs::write(dir.join("vault.png"), vault_png).unwrap();
    let message_png = stegoplus_core::stego::encrypt_and_embed_png(
        &cover,
        MESSAGE.as_bytes(),
        FIXTURE_PASSPHRASE.as_bytes(),
    )
    .unwrap();
    fs::write(dir.join("message.png"), message_png).unwrap();
}
