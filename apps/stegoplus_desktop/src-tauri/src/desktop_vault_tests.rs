//! Phase 3F-2: desktop vault policy (save first, conflicts, backup,
//! export), using synthetic credentials only.

use std::fs;
use std::path::PathBuf;

use super::*;
use stegoplus_core::vault::backup_path_for;

const PASS: &str = "synthetic desktop vault passphrase";
const MARKER: &str = "SYNTHETIC-DESKTOP-SECRET";

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "stegoplus-desktop-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir(&p).unwrap();
        Dir(p)
    }
    fn path(&self, name: &str) -> PathBuf {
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

/// Writes a synthetic `side` × `side` PNG cover into `dir`.
fn write_cover(dir: &Dir, side: u32) -> PathBuf {
    let raw = synthetic_png(side);
    let path = dir.path(&format!("cover{side}.png"));
    fs::write(&path, raw).unwrap();
    path
}

/// Minimal uncompressed PNG (stored deflate blocks), so the tests need no
/// image crate.
fn synthetic_png(side: u32) -> Vec<u8> {
    fn crc32(data: &[u8]) -> u32 {
        let mut c = 0xFFFF_FFFFu32;
        for &b in data {
            c ^= b as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
            }
        }
        !c
    }
    fn adler32(data: &[u8]) -> u32 {
        let (mut a, mut b) = (1u32, 0u32);
        for &d in data {
            a = (a + d as u32) % 65521;
            b = (b + a) % 65521;
        }
        (b << 16) | a
    }
    fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let mut c = Vec::with_capacity(4 + data.len());
        c.extend_from_slice(kind);
        c.extend_from_slice(data);
        out.extend_from_slice(&c);
        out.extend_from_slice(&crc32(&c).to_be_bytes());
    }
    let mut raw = Vec::new();
    for y in 0..side {
        raw.push(0u8); // filter: none
        for x in 0..side {
            raw.extend_from_slice(&[
                (x % 251) as u8,
                (y % 241) as u8,
                ((x * 7 + y * 3) % 256) as u8,
            ]);
        }
    }
    let mut z = vec![0x78, 0x01];
    let mut chunks = raw.chunks(65_535).peekable();
    while let Some(block) = chunks.next() {
        z.push(if chunks.peek().is_none() { 1 } else { 0 });
        z.extend_from_slice(&(block.len() as u16).to_le_bytes());
        z.extend_from_slice(&(!(block.len() as u16)).to_le_bytes());
        z.extend_from_slice(block);
    }
    z.extend_from_slice(&adler32(&raw).to_be_bytes());
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&side.to_be_bytes());
    ihdr.extend_from_slice(&side.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]); // 8-bit RGB
    let mut png = PNG_SIGNATURE.to_vec();
    chunk(&mut png, b"IHDR", &ihdr);
    chunk(&mut png, b"IDAT", &z);
    chunk(&mut png, b"IEND", &[]);
    png
}

fn fields(service: &str, password: &str) -> CredentialFields {
    CredentialFields {
        service: service.into(),
        username: "user@example.invalid".into(),
        password: password.into(),
        url: "https://example.invalid".into(),
        notes: String::new(),
    }
}

fn new_vault(dir: &Dir) -> (ActiveVault, PathBuf) {
    let cover = write_cover(dir, 520);
    let path = dir.path("IMG_0001.png");
    (ActiveVault::create(&cover, &path, PASS).unwrap(), path)
}

#[test]
fn cover_checks_reject_non_png_and_small_pictures() {
    let dir = Dir::new("cover");
    let small = write_cover(&dir, 200);
    assert!(read_cover(&small).unwrap_err().contains("too small"));
    let not_png = dir.path("photo.jpg");
    fs::write(&not_png, b"\xFF\xD8\xFFnot a png").unwrap();
    assert!(read_cover(&not_png).unwrap_err().contains("PNG"));
    let ok = write_cover(&dir, 520);
    assert_eq!(
        read_cover(&ok).unwrap(),
        fs::read(&ok).unwrap(),
        "cover bytes are passed through unchanged"
    );
}

#[test]
fn add_saves_immediately_and_copy_is_allowed_only_after_saving() {
    let dir = Dir::new("save-first");
    let (mut v, path) = new_vault(&dir);
    let out = v.add(&fields("Example", MARKER));
    assert!(out.applied && out.saved, "{out:?}");
    let id = parse_id(out.id.as_deref().unwrap()).unwrap();
    assert_eq!(v.password_for_copy(id).unwrap(), MARKER);
    let rows = v.list("");
    assert_eq!(rows.len(), 1);
    assert!(!rows[0].unsaved);
    // Summaries never carry secrets.
    let json = serde_json::to_string(&rows).unwrap();
    assert!(!json.contains(MARKER));
    assert!(!v.status().unsaved_changes);
    drop(v);

    // Saved for real: reopen and read it back.
    let v = ActiveVault::open(&path, PASS).unwrap();
    assert_eq!(v.secret(id, SecretField::Password).unwrap(), MARKER);
    assert!(ActiveVault::open(&path, "wrong synthetic").is_err());
}

#[test]
fn failed_save_keeps_change_unsaved_blocks_copy_and_export_then_discard_restores() {
    let dir = Dir::new("failed-save");
    let (mut v, path) = new_vault(&dir);
    let first = parse_id(v.add(&fields("First", "first-pw")).id.as_deref().unwrap()).unwrap();
    let saved_bytes = fs::read(&path).unwrap();

    // Another writer changes the file: the next save conflicts.
    let mut other = VaultSession::open(&path, PASS.as_bytes()).unwrap();
    other
        .vault_mut()
        .add_credential("Elsewhere", "", "x", None, None)
        .unwrap();
    let _ = other.save().unwrap();
    let newer = fs::read(&path).unwrap();
    assert_ne!(newer, saved_bytes);

    let out = v.update(first, &fields("First", "changed-pw"));
    assert!(out.applied && !out.saved && out.conflict, "{out:?}");
    assert_eq!(fs::read(&path).unwrap(), newer, "conflict never overwrites");
    assert!(
        v.password_for_copy(first).is_err(),
        "new password can't be copied before it is saved"
    );
    assert!(v.status().unsaved_changes);
    assert!(v.export_blocked().is_some());
    assert!(v.export_to(&dir.path("copy.png")).is_err());
    assert!(!dir.path("copy.png").exists());

    // Retrying still conflicts; discarding reloads the newer file.
    assert!(!v.retry_save().saved);
    v.discard_changes().unwrap();
    assert!(!v.status().unsaved_changes);
    let names: Vec<String> = v.list("").into_iter().map(|r| r.service).collect();
    assert_eq!(names, vec!["Elsewhere", "First"]);
    assert_eq!(
        v.password_for_copy(first).unwrap(),
        "first-pw",
        "the saved password was never overwritten"
    );
}

#[test]
fn update_and_delete_change_only_what_was_edited() {
    let dir = Dir::new("edit");
    let (mut v, path) = new_vault(&dir);
    let id = parse_id(v.add(&fields("Example", "pw-1")).id.as_deref().unwrap()).unwrap();

    // Name-only edit with an empty password keeps the password.
    let mut f = fields("Example Renamed", "");
    f.notes = "synthetic note".into();
    let out = v.update(id, &f);
    assert!(out.saved, "{out:?}");
    assert_eq!(v.secret(id, SecretField::Password).unwrap(), "pw-1");
    assert_eq!(v.secret(id, SecretField::Notes).unwrap(), "synthetic note");
    assert_eq!(v.list("renamed").len(), 1, "search by service");
    assert_eq!(
        v.list("example.invalid").len(),
        1,
        "search by username/website"
    );
    assert_eq!(v.update(id, &f).message, "No changes.");
    assert!(!v.add(&fields("  ", "x")).applied, "service required");

    assert!(v.delete(id).saved);
    assert!(v.list("").is_empty());
    drop(v);
    assert_eq!(ActiveVault::open(&path, PASS).unwrap().status().count, 0);
}

#[test]
fn export_is_the_saved_file_byte_for_byte_and_never_replaces_the_vault() {
    let dir = Dir::new("export");
    let (mut v, path) = new_vault(&dir);
    v.add(&fields("Example", MARKER));
    let dest = dir.path("exported.png");
    let msg = v.export_to(&dest).unwrap();
    assert!(msg.contains("separate copy"));
    let exported = fs::read(&dest).unwrap();
    assert_eq!(exported, fs::read(&path).unwrap());
    assert!(!exported
        .windows(MARKER.len())
        .any(|w| w == MARKER.as_bytes()));
    assert!(
        !dir.names().iter().any(|n| n.contains(".export-")),
        "no temp file left"
    );

    assert!(
        v.export_to(&path).is_err(),
        "can't export over the vault itself"
    );
    assert!(
        v.export_to(&backup_path_for(&path).unwrap()).is_err(),
        "or its backup"
    );

    // The copy opens independently with the same passphrase.
    let copy = ActiveVault::open(&dest, PASS).unwrap();
    assert_eq!(copy.status().count, 1);
}

#[test]
fn backup_session_is_read_only_until_restored() {
    let dir = Dir::new("backup");
    let (mut v, path) = new_vault(&dir);
    v.add(&fields("Kept", "k"));
    v.add(&fields("Newest", "n"));
    drop(v);
    fs::write(&path, b"damaged").unwrap();

    let mut v = ActiveVault::open(&path, PASS).unwrap();
    assert!(v.status().from_backup);
    assert!(!v.add(&fields("Blocked", "b")).applied);
    assert!(v.export_blocked().is_some());
    v.restore_backup().unwrap();
    assert!(!v.status().from_backup);
    assert!(
        dir.names().iter().any(|n| n.contains(".unreadable-")),
        "damaged file kept: {:?}",
        dir.names()
    );
    assert!(v.add(&fields("After restore", "r")).saved);
}

#[test]
fn creating_over_an_existing_file_is_refused() {
    let dir = Dir::new("exists");
    let cover = write_cover(&dir, 520);
    let path = dir.path("IMG_0001.png");
    fs::write(&path, b"existing user file").unwrap();
    assert!(ActiveVault::create(&cover, &path, PASS).is_err());
    assert_eq!(fs::read(&path).unwrap(), b"existing user file");
    assert!(
        ActiveVault::create(&cover, &dir.path("new.png"), "").is_err(),
        "empty passphrase refused"
    );
}
