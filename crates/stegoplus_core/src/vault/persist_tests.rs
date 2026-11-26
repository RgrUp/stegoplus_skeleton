//! Tests for [`super::persist`]. Every test runs in its own fresh
//! directory under the system temp dir; all credentials and passphrases
//! are synthetic fixtures.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};

use super::persist::{create_inner, restore_inner, save_inner, Stage};
use super::*;

/// Distinctive marker embedded in every synthetic password so the
/// plaintext scan can look for it in raw file bytes.
const MARKER: &str = "SYNTHETIC-PLAINTEXT-MARKER";
const PASS: &[u8] = b"synthetic-master-passphrase";

// ---------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let mut rnd = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut rnd);
        let name: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("stegoplus-persist-test-{name}"));
        fs::create_dir(&dir).expect("create test dir");
        TestDir(dir)
    }
    fn vault_path(&self) -> PathBuf {
        self.0.join("vault.png")
    }
    fn file_names(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
    fn temp_files(&self) -> Vec<String> {
        self.file_names().into_iter().filter(|n| n.contains(".tmp-")).collect()
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn cover_png(width: u32, height: u32) -> Vec<u8> {
    use ::image::{DynamicImage, ImageBuffer, Rgba};
    use std::io::Cursor;
    let img: ImageBuffer<Rgba<u8>, Vec<u8>> = ImageBuffer::from_fn(width, height, |x, y| {
        Rgba([(x % 256) as u8, (y % 256) as u8, (x.wrapping_add(y) % 256) as u8, 255])
    });
    let mut cursor = Cursor::new(Vec::new());
    DynamicImage::ImageRgba8(img).write_to(&mut cursor, ::image::ImageFormat::Png).unwrap();
    cursor.into_inner()
}

fn roomy_cover() -> Vec<u8> {
    cover_png(256, 256)
}

fn fixture_vault(n: usize, seed: u64) -> Vault {
    let mut vault = Vault::new();
    let mut rng = StdRng::seed_from_u64(seed);
    for i in 0..n {
        vault
            .add_credential_with_rng(
                format!("service-{i}"),
                format!("user-{i}"),
                format!("{MARKER}-pw-{i}"),
                Some(format!("https://example.test/{i}")),
                Some(format!("{MARKER} note {i}")),
                &mut rng,
            )
            .unwrap();
    }
    vault
}

fn assert_same_vault(a: &Vault, b: &Vault) {
    assert_eq!(a.len(), b.len());
    for cred in a.iter() {
        assert_eq!(b.get(cred.id()).expect("id present"), cred);
    }
}

/// Fails if any file in `dir` contains plaintext vault data.
fn assert_no_plaintext_on_disk(dir: &TestDir) {
    for name in dir.file_names() {
        let bytes = fs::read(dir.0.join(&name)).unwrap();
        for needle in [MARKER.as_bytes(), &VAULT_MAGIC[..], b"service-0", b"user-0"] {
            assert!(
                !bytes.windows(needle.len()).any(|w| w == needle),
                "file {name} contains plaintext {:?}",
                String::from_utf8_lossy(needle)
            );
        }
    }
}

fn create(dir: &TestDir, vault: &Vault) -> PathBuf {
    let path = dir.vault_path();
    create_vault_file(&path, &roomy_cover(), vault, PASS).expect("create");
    path
}

fn fail_at(stage: Stage) -> impl FnMut(Stage, &Path) -> io::Result<()> {
    move |s, _| if s == stage { Err(io::Error::other("simulated interruption")) } else { Ok(()) }
}

fn corrupt_at(stage: Stage) -> impl FnMut(Stage, &Path) -> io::Result<()> {
    move |s, p| {
        if s == stage {
            let mut bytes = fs::read(p)?;
            let mid = bytes.len() / 2;
            for b in &mut bytes[mid..mid + 64] {
                *b ^= 0xFF;
            }
            fs::write(p, bytes)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------
// Create / open / save
// ---------------------------------------------------------------------

#[test]
fn create_and_open_encrypted_vault_image() {
    let dir = TestDir::new();
    let vault = fixture_vault(5, 1);
    let path = dir.vault_path();
    let report = create_vault_file(&path, &roomy_cover(), &vault, PASS).expect("create");
    assert_eq!(report.backup_path, None);

    let loaded = load_vault_file(&path, PASS).expect("load");
    assert_same_vault(&vault, &loaded);
    assert_eq!(dir.file_names(), vec!["vault.png".to_string()]);
    assert_no_plaintext_on_disk(&dir);
}

#[test]
fn create_refuses_to_overwrite_an_existing_file() {
    let dir = TestDir::new();
    let path = dir.vault_path();
    fs::write(&path, b"pre-existing file").unwrap();

    let err = create_vault_file(&path, &roomy_cover(), &fixture_vault(1, 1), PASS).unwrap_err();
    assert!(matches!(err, PersistError::AlreadyExists), "{err:?}");
    assert_eq!(fs::read(&path).unwrap(), b"pre-existing file");
    assert!(dir.temp_files().is_empty());
}

#[test]
fn save_updated_vault_preserves_every_credential_and_backs_up_previous() {
    let dir = TestDir::new();
    let original = fixture_vault(4, 2);
    let path = create(&dir, &original);
    let original_bytes = fs::read(&path).unwrap();

    let mut updated = load_vault_file(&path, PASS).unwrap();
    let new_id = updated.add_credential("added", "new-user", format!("{MARKER}-new"), None, None).unwrap();
    let first_id = original.iter().next().unwrap().id();
    updated.update_credential(first_id, CredentialUpdate::new().username("renamed")).unwrap();

    let report = save_vault_file(&path, &roomy_cover(), &updated, PASS).expect("save");
    let backup = backup_path_for(&path).unwrap();
    assert_eq!(report.backup_path.as_deref(), Some(backup.as_path()));
    #[cfg(unix)]
    assert!(report.directory_synced);

    // Primary holds the updated vault, with every pre-existing credential.
    let reloaded = load_vault_file(&path, PASS).unwrap();
    assert_same_vault(&updated, &reloaded);
    assert_eq!(reloaded.get(new_id).unwrap().service(), "added");
    assert_eq!(reloaded.get(first_id).unwrap().username(), "renamed");
    for cred in original.iter().skip(1) {
        assert_eq!(reloaded.get(cred.id()).unwrap(), cred);
    }

    // Backup is a byte-exact copy of the previous valid image.
    assert_eq!(fs::read(&backup).unwrap(), original_bytes);
    assert_same_vault(&original, &load_vault_file(&backup, PASS).unwrap());

    assert_eq!(dir.file_names(), vec!["vault.png".to_string(), "vault.png.bak".to_string()]);
    assert_no_plaintext_on_disk(&dir);
}

#[test]
fn successive_saves_keep_the_immediately_previous_version_as_backup() {
    let dir = TestDir::new();
    let v1 = fixture_vault(1, 3);
    let path = create(&dir, &v1);

    let mut v2 = load_vault_file(&path, PASS).unwrap();
    v2.add_credential("second", "u", "p2", None, None).unwrap();
    save_vault_file(&path, &roomy_cover(), &v2, PASS).unwrap();
    let v2_bytes = fs::read(&path).unwrap();

    let mut v3 = load_vault_file(&path, PASS).unwrap();
    v3.add_credential("third", "u", "p3", None, None).unwrap();
    save_vault_file(&path, &roomy_cover(), &v3, PASS).unwrap();

    assert_eq!(fs::read(backup_path_for(&path).unwrap()).unwrap(), v2_bytes);
    assert_same_vault(&v3, &load_vault_file(&path, PASS).unwrap());
    assert!(dir.temp_files().is_empty());
}

#[cfg(unix)]
#[test]
fn written_images_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TestDir::new();
    let path = create(&dir, &fixture_vault(1, 4));
    save_vault_file(&path, &roomy_cover(), &fixture_vault(2, 4), PASS).unwrap();
    for p in [path.clone(), backup_path_for(&path).unwrap()] {
        assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600, "{p:?}");
    }
}

// ---------------------------------------------------------------------
// Wrong passphrase, corrupt / invalid images, input validation
// ---------------------------------------------------------------------

#[test]
fn wrong_passphrase_fails_to_load_and_save_changes_nothing() {
    let dir = TestDir::new();
    let path = create(&dir, &fixture_vault(2, 5));
    let before = fs::read(&path).unwrap();

    let err = load_vault_file(&path, b"wrong-passphrase").unwrap_err();
    assert!(matches!(err, PersistError::Open(VaultImageError::ExtractFailed(_))), "{err:?}");

    let err = save_vault_file(&path, &roomy_cover(), &fixture_vault(3, 5), b"wrong-passphrase").unwrap_err();
    assert!(matches!(err, PersistError::ExistingVaultUnreadable(_)), "{err:?}");
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(dir.file_names(), vec!["vault.png".to_string()]);
}

#[test]
fn corrupt_or_invalid_images_fail_to_load() {
    let dir = TestDir::new();
    let path = create(&dir, &fixture_vault(2, 6));

    let mut bytes = fs::read(&path).unwrap();
    let mid = bytes.len() / 2;
    for b in &mut bytes[mid..mid + 64] {
        *b ^= 0xFF;
    }
    fs::write(&path, &bytes).unwrap();
    assert!(matches!(load_vault_file(&path, PASS), Err(PersistError::Open(_))));

    fs::write(&path, b"not a png").unwrap();
    assert!(matches!(load_vault_file(&path, PASS), Err(PersistError::Open(_))));

    fs::write(&path, b"").unwrap();
    assert!(matches!(load_vault_file(&path, PASS), Err(PersistError::Open(_))));

    // Saving over a corrupt primary is refused (would otherwise rotate a
    // corrupt image into the backup slot).
    let err = save_vault_file(&path, &roomy_cover(), &fixture_vault(1, 6), PASS).unwrap_err();
    assert!(matches!(err, PersistError::ExistingVaultUnreadable(_)), "{err:?}");
    assert_eq!(fs::read(&path).unwrap(), b"");
}

#[test]
fn oversized_file_is_rejected_before_reading() {
    let dir = TestDir::new();
    let path = dir.vault_path();
    let f = fs::File::create(&path).unwrap();
    f.set_len(MAX_VAULT_IMAGE_BYTES + 1).unwrap(); // sparse
    drop(f);
    assert!(matches!(load_vault_file(&path, PASS), Err(PersistError::FileTooLarge { .. })));
}

#[test]
fn missing_files_and_bad_inputs_are_reported() {
    let dir = TestDir::new();
    let path = dir.vault_path();
    let cover = roomy_cover();
    let v = fixture_vault(1, 7);

    assert!(matches!(load_vault_file(&path, PASS), Err(PersistError::NotFound)));
    assert!(matches!(load_vault_file_with_fallback(&path, PASS), Err(PersistError::NotFound)));
    assert!(matches!(save_vault_file(&path, &cover, &v, PASS), Err(PersistError::NotFound)));
    assert!(matches!(create_vault_file(&path, &cover, &v, b""), Err(PersistError::EmptyPassphrase)));
    assert!(matches!(save_vault_file(&path, &cover, &v, b""), Err(PersistError::EmptyPassphrase)));
    assert!(matches!(restore_vault_from_backup(&path, b""), Err(PersistError::EmptyPassphrase)));
    assert!(matches!(load_vault_file(Path::new("/"), PASS), Err(PersistError::InvalidPath)));
    // A directory at the vault path is refused, not read.
    fs::create_dir(&path).unwrap();
    assert!(matches!(load_vault_file(&path, PASS), Err(PersistError::Io { .. })));
    fs::remove_dir(&path).unwrap();
    assert!(matches!(create_vault_file(&dir.0.join(".."), &cover, &v, PASS), Err(PersistError::InvalidPath)));
    assert!(dir.file_names().is_empty());
}

// ---------------------------------------------------------------------
// Capacity
// ---------------------------------------------------------------------

#[test]
fn insufficient_capacity_writes_nothing_and_preserves_previous_vault() {
    let dir = TestDir::new();
    let tiny = cover_png(8, 8);

    // Create: nothing is written.
    let err = create_vault_file(&dir.vault_path(), &tiny, &fixture_vault(3, 8), PASS).unwrap_err();
    assert!(matches!(err, PersistError::Embed(VaultImageError::EmbedFailed(_))), "{err:?}");
    assert!(dir.file_names().is_empty());

    // Save: primary untouched, no backup rotated, no temps.
    let original = fixture_vault(2, 8);
    let path = create(&dir, &original);
    let before = fs::read(&path).unwrap();
    let err = save_vault_file(&path, &tiny, &fixture_vault(3, 8), PASS).unwrap_err();
    assert!(matches!(err, PersistError::Embed(_)), "{err:?}");
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(dir.file_names(), vec!["vault.png".to_string()]);
}

// ---------------------------------------------------------------------
// Interrupted / failed writes
// ---------------------------------------------------------------------

#[test]
fn failure_at_any_save_stage_preserves_the_previous_vault_and_cleans_up() {
    for stage in [Stage::TempWritten, Stage::BackupTempWritten, Stage::BeforeReplace] {
        let dir = TestDir::new();
        let original = fixture_vault(3, 9);
        let path = create(&dir, &original);
        let before = fs::read(&path).unwrap();

        let err = save_inner(&path, &roomy_cover(), &fixture_vault(4, 99), PASS, &mut fail_at(stage)).unwrap_err();
        assert!(matches!(err, PersistError::Io { .. }), "{stage:?}: {err:?}");

        assert_eq!(fs::read(&path).unwrap(), before, "{stage:?}: primary changed");
        assert_same_vault(&original, &load_vault_file(&path, PASS).unwrap());
        assert!(dir.temp_files().is_empty(), "{stage:?}: temp files left: {:?}", dir.file_names());
        assert_no_plaintext_on_disk(&dir);
    }
}

#[test]
fn corrupted_new_image_fails_verification_and_is_never_installed() {
    let dir = TestDir::new();
    let original = fixture_vault(3, 10);
    let path = create(&dir, &original);
    let before = fs::read(&path).unwrap();

    let err = save_inner(&path, &roomy_cover(), &fixture_vault(4, 10), PASS, &mut corrupt_at(Stage::TempWritten))
        .unwrap_err();
    assert!(matches!(err, PersistError::VerificationFailed), "{err:?}");
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(dir.file_names(), vec!["vault.png".to_string()], "no backup rotated, no temps left");
}

#[test]
fn corrupted_backup_copy_fails_verification_and_keeps_existing_backup() {
    let dir = TestDir::new();
    let path = create(&dir, &fixture_vault(1, 11));
    save_vault_file(&path, &roomy_cover(), &fixture_vault(2, 11), PASS).unwrap();
    let primary_before = fs::read(&path).unwrap();
    let backup_before = fs::read(backup_path_for(&path).unwrap()).unwrap();

    let err = save_inner(&path, &roomy_cover(), &fixture_vault(3, 11), PASS, &mut corrupt_at(Stage::BackupTempWritten))
        .unwrap_err();
    assert!(matches!(err, PersistError::VerificationFailed), "{err:?}");
    assert_eq!(fs::read(&path).unwrap(), primary_before);
    assert_eq!(fs::read(backup_path_for(&path).unwrap()).unwrap(), backup_before);
    assert!(dir.temp_files().is_empty());
}

#[test]
fn failed_create_leaves_no_files() {
    for stage in [Stage::TempWritten, Stage::BeforeReplace] {
        let dir = TestDir::new();
        let err = create_inner(&dir.vault_path(), &roomy_cover(), &fixture_vault(1, 12), PASS, &mut fail_at(stage))
            .unwrap_err();
        assert!(matches!(err, PersistError::Io { .. }), "{err:?}");
        assert!(dir.file_names().is_empty(), "{stage:?}: {:?}", dir.file_names());
    }
}

#[test]
fn stale_temp_files_from_a_crash_are_ignored_and_cleaned_up() {
    let dir = TestDir::new();
    let original = fixture_vault(2, 13);
    let path = create(&dir, &original);

    // Simulate a process killed mid-write: a truncated temp file.
    let partial = fs::read(&path).unwrap();
    fs::write(dir.0.join(".vault.png.tmp-deadbeefdeadbeef"), &partial[..partial.len() / 3]).unwrap();
    // Unrelated files must survive cleanup.
    fs::write(dir.0.join(".other.png.tmp-0000000000000000"), b"x").unwrap();
    fs::write(dir.0.join("notes.txt"), b"x").unwrap();

    assert_same_vault(&original, &load_vault_file(&path, PASS).unwrap());
    save_vault_file(&path, &roomy_cover(), &original, PASS).expect("save despite stale temp");

    assert_eq!(cleanup_stale_temp_files(&path).unwrap(), 1);
    assert_eq!(
        dir.file_names(),
        vec![".other.png.tmp-0000000000000000", "notes.txt", "vault.png", "vault.png.bak"]
    );
    assert_eq!(cleanup_stale_temp_files(&path).unwrap(), 0);
}

// ---------------------------------------------------------------------
// Backup recovery
// ---------------------------------------------------------------------

#[test]
fn corrupt_primary_falls_back_to_backup_and_can_be_restored() {
    let dir = TestDir::new();
    let v1 = fixture_vault(2, 14);
    let path = create(&dir, &v1);
    let v2 = fixture_vault(3, 14);
    save_vault_file(&path, &roomy_cover(), &v2, PASS).unwrap();

    // Primary gets damaged (e.g. by an external tool or disk error).
    fs::write(&path, b"damaged").unwrap();

    let (loaded, source) = load_vault_file_with_fallback(&path, PASS).expect("fallback");
    assert_eq!(source, LoadSource::Backup);
    assert_same_vault(&v1, &loaded);
    assert_eq!(fs::read(&path).unwrap(), b"damaged", "fallback load must not modify files");

    let report = restore_vault_from_backup(&path, PASS).expect("restore");
    let quarantined = report.quarantined_primary.expect("damaged primary kept");
    assert_eq!(fs::read(&quarantined).unwrap(), b"damaged");
    assert_same_vault(&v1, &load_vault_file(&path, PASS).unwrap());
    assert!(backup_path_for(&path).unwrap().exists(), "backup kept");
    assert!(dir.temp_files().is_empty());

    let (_, source) = load_vault_file_with_fallback(&path, PASS).unwrap();
    assert_eq!(source, LoadSource::Primary);
    assert_no_plaintext_on_disk(&dir);
}

#[test]
fn missing_primary_can_be_restored_from_backup() {
    let dir = TestDir::new();
    let v1 = fixture_vault(2, 15);
    let path = create(&dir, &v1);
    save_vault_file(&path, &roomy_cover(), &fixture_vault(1, 15), PASS).unwrap();
    fs::remove_file(&path).unwrap();

    let (_, source) = load_vault_file_with_fallback(&path, PASS).unwrap();
    assert_eq!(source, LoadSource::Backup);
    let report = restore_vault_from_backup(&path, PASS).unwrap();
    assert_eq!(report.quarantined_primary, None);
    assert_same_vault(&v1, &load_vault_file(&path, PASS).unwrap());
}

#[test]
fn restore_refuses_to_overwrite_a_readable_primary_or_use_a_bad_backup() {
    let dir = TestDir::new();
    let path = create(&dir, &fixture_vault(1, 16));

    assert!(matches!(restore_vault_from_backup(&path, PASS), Err(PersistError::BackupMissing)));

    let v2 = fixture_vault(2, 16);
    save_vault_file(&path, &roomy_cover(), &v2, PASS).unwrap();
    let primary = fs::read(&path).unwrap();
    assert!(matches!(restore_vault_from_backup(&path, PASS), Err(PersistError::PrimaryIsReadable)));
    assert_eq!(fs::read(&path).unwrap(), primary);

    // Wrong passphrase: backup does not open, so nothing is touched.
    fs::write(&path, b"damaged").unwrap();
    assert!(matches!(restore_vault_from_backup(&path, b"wrong"), Err(PersistError::Open(_))));
    assert_eq!(fs::read(&path).unwrap(), b"damaged");

    // Corrupt backup: refused.
    fs::write(backup_path_for(&path).unwrap(), b"also damaged").unwrap();
    assert!(matches!(restore_vault_from_backup(&path, PASS), Err(PersistError::Open(_))));
    assert!(matches!(load_vault_file_with_fallback(&path, PASS), Err(PersistError::Open(_))));
    assert!(dir.temp_files().is_empty());
}

#[test]
fn interrupted_restore_leaves_primary_and_backup_intact() {
    for stage in [Stage::TempWritten, Stage::BeforeReplace] {
        let dir = TestDir::new();
        let v1 = fixture_vault(1, 17);
        let path = create(&dir, &v1);
        save_vault_file(&path, &roomy_cover(), &fixture_vault(2, 17), PASS).unwrap();
        let backup_bytes = fs::read(backup_path_for(&path).unwrap()).unwrap();
        fs::write(&path, b"damaged").unwrap();

        let err = restore_inner(&path, PASS, &mut fail_at(stage)).unwrap_err();
        assert!(matches!(err, PersistError::Io { .. }), "{err:?}");
        assert_eq!(fs::read(&path).unwrap(), b"damaged");
        assert_eq!(fs::read(backup_path_for(&path).unwrap()).unwrap(), backup_bytes);
        assert!(dir.temp_files().is_empty());
        // A later, uninterrupted restore still succeeds.
        restore_vault_from_backup(&path, PASS).unwrap();
        assert_same_vault(&v1, &load_vault_file(&path, PASS).unwrap());
    }
}
