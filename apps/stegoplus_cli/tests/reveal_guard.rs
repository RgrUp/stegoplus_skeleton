//! Phase 3F-1: `reveal` must refuse a credential vault without writing any
//! file, while ordinary Hide/Reveal keeps working.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_stegoplus_cli");
const PASS: &str = "synthetic-cli-guard-pass";
const MARKER: &str = "SYNTHETIC-CLI-GUARD-SECRET";

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "stegoplus-cli-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir(&p).unwrap();
        Dir(p)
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
    use image::{DynamicImage, ImageBuffer, Rgba};
    let img = ImageBuffer::from_fn(256, 256, |x, y| {
        Rgba([(x % 256) as u8, (y % 256) as u8, ((x * y) % 256) as u8, 255])
    });
    let mut c = std::io::Cursor::new(Vec::new());
    DynamicImage::ImageRgba8(img)
        .write_to(&mut c, image::ImageFormat::Png)
        .unwrap();
    c.into_inner()
}

#[test]
fn reveal_refuses_a_vault_and_writes_nothing() {
    let dir = Dir::new("reveal-vault");
    let mut vault = stegoplus_core::Vault::new();
    vault
        .add_credential("Example", "user", MARKER, None, Some(MARKER.into()))
        .unwrap();
    let png = stegoplus_core::embed_vault(&vault, &cover_png(), PASS.as_bytes()).unwrap();
    let stego = dir.0.join("IMG_0001.png");
    fs::write(&stego, &png).unwrap();

    let out = Command::new(BIN)
        .arg("reveal")
        .arg(&stego)
        .arg(PASS)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("password vault"), "stderr: {stderr}");
    assert!(
        !stdout.contains(MARKER) && !stderr.contains(MARKER),
        "no vault content printed"
    );
    assert_eq!(
        dir.names(),
        vec!["IMG_0001.png"],
        "no revealed.bin or temp file"
    );
}

#[test]
fn ordinary_hide_and_reveal_still_work() {
    let dir = Dir::new("hide-reveal");
    let cover = dir.0.join("cover.png");
    fs::write(&cover, cover_png()).unwrap();
    let msg = dir.0.join("msg.txt");
    fs::write(&msg, b"An ordinary synthetic message.").unwrap();
    let stego = dir.0.join("out.png");

    let st = Command::new(BIN)
        .args(["hide"])
        .arg(&cover)
        .arg(PASS)
        .arg("--out")
        .arg(&stego)
        .arg("--msg-file")
        .arg(&msg)
        .status()
        .unwrap();
    assert!(st.success());
    let revealed = dir.0.join("revealed.txt");
    let st = Command::new(BIN)
        .arg("reveal")
        .arg(&stego)
        .arg(PASS)
        .arg("--out")
        .arg(&revealed)
        .status()
        .unwrap();
    assert!(st.success());
    assert_eq!(
        fs::read(&revealed).unwrap(),
        b"An ordinary synthetic message."
    );

    // Wrong passphrase: error, no output file.
    let bad = dir.0.join("bad.txt");
    let st = Command::new(BIN)
        .arg("reveal")
        .arg(&stego)
        .arg("wrong")
        .arg("--out")
        .arg(&bad)
        .status()
        .unwrap();
    assert!(!st.success());
    assert!(!bad.exists());
}
