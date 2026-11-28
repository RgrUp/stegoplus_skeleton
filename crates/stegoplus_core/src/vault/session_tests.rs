//! Direct tests of the Rust session API used by the desktop app and CLI
//! (the C interface tests in `ffi_vault_tests.rs` cover the same behaviour
//! through the FFI).

use std::fs;
use std::io::Cursor;
use std::path::PathBuf;

use image::{DynamicImage, ImageBuffer, Rgba};

use super::*;
use crate::vault::{CredentialUpdate, PersistError};

const PASS: &[u8] = b"synthetic-session-pass";

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "stegoplus-session-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir(&p).unwrap();
        Dir(p)
    }
    fn vault(&self) -> PathBuf {
        self.0.join("IMG_0001.png")
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn cover() -> Vec<u8> {
    let img = ImageBuffer::from_fn(320, 320, |x, y| {
        Rgba([(x % 256) as u8, (y % 256) as u8, ((x ^ y) % 256) as u8, 255])
    });
    let mut c = Cursor::new(Vec::new());
    DynamicImage::ImageRgba8(img)
        .write_to(&mut c, image::ImageFormat::Png)
        .unwrap();
    c.into_inner()
}

#[test]
fn create_save_reopen_export_and_reload() {
    let dir = Dir::new("roundtrip");
    let mut s = VaultSession::create(dir.vault(), &cover(), PASS).unwrap();
    assert_eq!(s.source(), LoadSource::Primary);
    let id = s
        .vault_mut()
        .add_credential("Example", "user", "pw-one", None, None)
        .unwrap();
    let _ = s.save().unwrap();
    assert_eq!(s.export_image().unwrap(), fs::read(dir.vault()).unwrap());

    // Unsaved change: not exported, discarded by reload.
    s.vault_mut()
        .update_credential(id, CredentialUpdate::new().password("pw-unsaved"))
        .unwrap();
    assert_eq!(s.export_image().unwrap(), fs::read(dir.vault()).unwrap());
    assert_eq!(s.reload().unwrap(), LoadSource::Primary);
    assert_eq!(s.vault().get(id).unwrap().password(), "pw-one");
    drop(s);

    let s = VaultSession::open(dir.vault(), PASS).unwrap();
    assert_eq!(s.vault().get(id).unwrap().service(), "Example");
    assert!(matches!(
        VaultSession::open(dir.vault(), b"wrong"),
        Err(PersistError::Open(_))
    ));
    assert!(matches!(
        VaultSession::create(dir.vault(), &cover(), PASS),
        Err(PersistError::AlreadyExists)
    ));
}

#[test]
fn stale_session_conflicts_and_keeps_changes_until_reload() {
    let dir = Dir::new("conflict");
    let mut a = VaultSession::create(dir.vault(), &cover(), PASS).unwrap();
    let mut b = VaultSession::open(dir.vault(), PASS).unwrap();
    b.vault_mut()
        .add_credential("From B", "", "b", None, None)
        .unwrap();
    let _ = b.save().unwrap();
    let on_disk = fs::read(dir.vault()).unwrap();

    a.vault_mut()
        .add_credential("From A", "", "a", None, None)
        .unwrap();
    assert!(matches!(
        a.save(),
        Err(SessionError::Persist(PersistError::Conflict))
    ));
    assert_eq!(fs::read(dir.vault()).unwrap(), on_disk, "nothing written");
    assert_eq!(a.vault().len(), 1, "A keeps its unsaved change");
    assert!(matches!(
        a.export_image(),
        Err(SessionError::Persist(PersistError::Conflict))
    ));
    a.reload().unwrap();
    let names: Vec<String> = a.vault().list().into_iter().map(|c| c.service).collect();
    assert_eq!(names, vec!["From B"]);
    let _ = a.save().unwrap();
}

#[test]
fn backup_session_is_read_only_until_restored() {
    let dir = Dir::new("backup");
    let mut s = VaultSession::create(dir.vault(), &cover(), PASS).unwrap();
    s.vault_mut()
        .add_credential("Kept", "", "k", None, None)
        .unwrap();
    let _ = s.save().unwrap();
    s.vault_mut()
        .add_credential("Newest", "", "n", None, None)
        .unwrap();
    let _ = s.save().unwrap();
    drop(s);
    fs::write(dir.vault(), b"damaged").unwrap();

    let mut s = VaultSession::open(dir.vault(), PASS).unwrap();
    assert!(s.is_from_backup());
    assert!(matches!(s.save(), Err(SessionError::ReadOnlyBackup)));
    assert!(matches!(
        s.export_image(),
        Err(SessionError::ReadOnlyBackup)
    ));
    s.restore_backup().unwrap();
    assert!(!s.is_from_backup());
    assert_eq!(s.export_image().unwrap(), fs::read(dir.vault()).unwrap());
    let _ = s.save().unwrap();
    assert!(matches!(
        s.restore_backup(),
        Err(PersistError::PrimaryIsReadable)
    ));
}

#[test]
fn export_to_file_is_byte_for_byte_and_refuses_vault_paths_and_existing_files() {
    let dir = Dir::new("export-file");
    let mut s = VaultSession::create(dir.vault(), &cover(), PASS).unwrap();
    s.vault_mut()
        .add_credential("Example", "", "pw", None, None)
        .unwrap();
    let _ = s.save().unwrap();

    let dest = dir.0.join("copy.png");
    s.export_to_file(&dest, false).unwrap();
    assert_eq!(fs::read(&dest).unwrap(), fs::read(dir.vault()).unwrap());
    assert!(matches!(
        s.export_to_file(&dest, false),
        Err(SessionError::ExportExists)
    ));
    s.export_to_file(&dest, true).unwrap();

    assert!(matches!(
        s.export_to_file(&dir.vault(), true),
        Err(SessionError::ExportOntoVault)
    ));
    let bak = crate::vault::backup_path_for(&dir.vault()).unwrap();
    assert!(matches!(
        s.export_to_file(&bak, true),
        Err(SessionError::ExportOntoVault)
    ));
    // Same file through a different spelling of the path.
    let dotted = dir.0.join(".").join("IMG_0001.png");
    assert!(matches!(
        s.export_to_file(&dotted, true),
        Err(SessionError::ExportOntoVault)
    ));

    // A missing destination folder fails cleanly.
    assert!(matches!(
        s.export_to_file(&dir.0.join("missing").join("x.png"), false),
        Err(SessionError::ExportIo(_))
    ));
    let leftovers: Vec<_> = fs::read_dir(&dir.0)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.contains(".export-"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}
