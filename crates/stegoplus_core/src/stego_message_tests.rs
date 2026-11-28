//! Phase 3F-1: credential vaults must never be revealed or written as an
//! ordinary hidden message, and message Hide/Reveal must keep working.

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use image::{DynamicImage, ImageBuffer, Rgba};

use super::*;
use crate::vault::{embed_vault, serialize, Vault};

const PASS: &[u8] = b"synthetic-guard-passphrase";
const MARKER: &str = "SYNTHETIC-GUARD-SECRET";

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let p = std::env::temp_dir().join(format!(
            "stegoplus-guard-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir(&p).unwrap();
        Dir(p)
    }
    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
    fn names(&self) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn cover_png() -> Vec<u8> {
    let img = ImageBuffer::from_fn(256, 256, |x, y| {
        Rgba([(x % 256) as u8, (y % 256) as u8, ((x + y) % 256) as u8, 255])
    });
    let mut c = Cursor::new(Vec::new());
    DynamicImage::ImageRgba8(img)
        .write_to(&mut c, image::ImageFormat::Png)
        .unwrap();
    c.into_inner()
}

fn vault_with_secret() -> Vault {
    let mut v = Vault::new();
    v.add_credential(
        "Example",
        "user@example.invalid",
        MARKER,
        Some("https://example.invalid".into()),
        Some(MARKER.into()),
    )
    .unwrap();
    v
}

fn is_vault_refusal(e: &anyhow::Error) -> bool {
    e.downcast_ref::<CredentialVaultPayload>().is_some()
}

fn write(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
}

#[test]
fn vault_payload_detection_matches_serialized_vaults_only() {
    assert!(is_credential_vault_payload(
        &serialize(&Vault::new()).unwrap()
    ));
    assert!(is_credential_vault_payload(
        &serialize(&vault_with_secret()).unwrap()
    ));
    assert!(!is_credential_vault_payload(b""));
    assert!(!is_credential_vault_payload(b"VLT1"));
    assert!(!is_credential_vault_payload(
        b"VLT1 is just text in a message"
    ));
    assert!(!is_credential_vault_payload(b"hello"));
    assert!(!is_credential_vault_payload(b"VLT2\0\x01"));
}

#[test]
fn reveal_file_refuses_a_vault_without_creating_the_output_file() {
    let dir = Dir::new("reveal-file");
    let stego = dir.file("IMG_0001.png");
    write(
        &stego,
        &embed_vault(&vault_with_secret(), &cover_png(), PASS).unwrap(),
    );
    let out = dir.file("revealed.bin");

    let err = reveal_file(&stego, PASS, &out).unwrap_err();
    assert!(is_vault_refusal(&err), "{err:#}");
    assert!(!out.exists(), "no output file for a vault");
    assert_eq!(
        dir.names(),
        vec!["IMG_0001.png"],
        "no temp or plaintext files"
    );
    assert!(
        !format!("{err:#}").contains(MARKER),
        "error carries no vault content"
    );

    // The vault still opens normally through the vault API.
    let vault = crate::vault::open_vault(&fs::read(&stego).unwrap(), PASS).unwrap();
    assert_eq!(vault.len(), 1);
}

#[test]
fn in_memory_message_reveal_refuses_vaults() {
    let stego = embed_vault(&Vault::new(), &cover_png(), PASS).unwrap();
    let err = reveal_message_png(&stego, PASS).unwrap_err();
    assert!(is_vault_refusal(&err));

    let dir = Dir::new("reveal-path");
    let path = dir.file("photo.png");
    write(
        &path,
        &embed_vault(&vault_with_secret(), &cover_png(), PASS).unwrap(),
    );
    assert!(is_vault_refusal(
        &reveal_message_from_path(&path, PASS).unwrap_err()
    ));
    assert_eq!(dir.names(), vec!["photo.png"]);
}

#[test]
fn wrong_passphrase_and_damaged_images_create_no_output_file() {
    let dir = Dir::new("reveal-fail");
    let stego = dir.file("msg.png");
    write(
        &stego,
        &encrypt_and_embed_png(&cover_png(), b"hello", PASS).unwrap(),
    );
    let out = dir.file("out.txt");
    let err = reveal_file(&stego, b"wrong-synthetic", &out).unwrap_err();
    assert!(!is_vault_refusal(&err));
    assert!(!out.exists());
    write(&dir.file("broken.png"), b"not a png");
    assert!(reveal_file(&dir.file("broken.png"), PASS, &out).is_err());
    assert!(!out.exists());
}

#[test]
fn ordinary_messages_still_reveal_including_text_starting_with_vlt1() {
    let dir = Dir::new("messages");
    let cover = dir.file("cover.png");
    write(&cover, &cover_png());
    for message in [
        &b"An ordinary hidden message."[..],
        b"VLT1 looks like a vault but is text",
        &[0xff, 0x00, 0x10],
    ] {
        // File-based Hide/Reveal (CLI and desktop), compressed as they use it.
        let stego = dir.file("stego.png");
        hide_bytes(&cover, &stego, PASS, message, 6).unwrap();
        let out = dir.file("revealed.bin");
        reveal_file(&stego, PASS, &out).unwrap();
        assert_eq!(fs::read(&out).unwrap(), message);
        assert_eq!(
            &reveal_message_from_path(&stego, PASS).unwrap()[..],
            message
        );
        // In-memory Hide/Reveal (iOS).
        let png = encrypt_and_embed_png(&cover_png(), message, PASS).unwrap();
        assert_eq!(&reveal_message_png(&png, PASS).unwrap()[..], message);
        fs::remove_file(&out).unwrap();
    }
}

#[test]
fn message_hide_refuses_a_serialized_vault_payload() {
    let dir = Dir::new("hide-guard");
    let cover = dir.file("cover.png");
    write(&cover, &cover_png());
    let payload = dir.file("payload.bin");
    write(&payload, &serialize(&vault_with_secret()).unwrap());
    let out = dir.file("out.png");
    let err = hide_file(&cover, &out, PASS, &payload, 6).unwrap_err();
    assert!(is_vault_refusal(&err));
    assert!(!out.exists());
    let err = hide_bytes(&cover, &out, PASS, &serialize(&Vault::new()).unwrap(), 0).unwrap_err();
    assert!(is_vault_refusal(&err));
    assert!(!out.exists());
}

#[test]
fn failed_write_never_removes_an_existing_output_file() {
    let dir = Dir::new("existing");
    let stego = dir.file("msg.png");
    write(
        &stego,
        &encrypt_and_embed_png(&cover_png(), b"hello", PASS).unwrap(),
    );
    // A directory in place of the output file makes the write fail.
    let out = dir.file("outdir");
    fs::create_dir(&out).unwrap();
    assert!(reveal_file(&stego, PASS, &out).is_err());
    assert!(out.is_dir(), "existing path left in place");
}
