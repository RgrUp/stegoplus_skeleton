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
    fn all_names(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
    /// Directory listing without the (always-kept, empty) lock file.
    fn file_names(&self) -> Vec<String> {
        self.all_names().into_iter().filter(|n| n != ".vault.png.lock").collect()
    }
    fn temp_files(&self) -> Vec<String> {
        self.all_names().into_iter().filter(|n| n.contains(".tmp-")).collect()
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

/// Fails if any file in `dir` contains plaintext vault data as raw bytes.
/// (Plaintext hidden *inside* the image's LSB stream is checked
/// separately in `image_tests`.)
fn assert_no_plaintext_on_disk(dir: &TestDir) {
    for name in dir.all_names() {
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

/// Creates a vault file and returns (path, fingerprint).
fn create(dir: &TestDir, vault: &Vault) -> (PathBuf, VaultFingerprint) {
    let path = dir.vault_path();
    let report = create_vault_file(&path, &roomy_cover(), vault, PASS).expect("create");
    (path, report.fingerprint)
}

/// Saves and returns the new fingerprint.
fn save(path: &Path, vault: &Vault, expected: &VaultFingerprint) -> VaultFingerprint {
    save_vault_file(path, &roomy_cover(), vault, PASS, expected).expect("save").fingerprint
}

fn fp_of_file(path: &Path) -> VaultFingerprint {
    VaultFingerprint::of_image(&fs::read(path).unwrap())
}

fn read_opt(path: &Path) -> Option<Vec<u8>> {
    fs::read(path).ok()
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

/// Simulates a writer that ignores the lock and replaces the primary at
/// the given stage.
fn rogue_write_at(stage: Stage, primary: PathBuf, bytes: Vec<u8>) -> impl FnMut(Stage, &Path) -> io::Result<()> {
    move |s, _| {
        if s == stage {
            fs::write(&primary, &bytes)?;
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
    assert_eq!(report.fingerprint, fp_of_file(&path));
    #[cfg(unix)]
    assert_eq!(report.durability, Durability::Synced);

    let loaded = load_vault_file(&path, PASS).expect("load");
    assert_same_vault(&vault, &loaded.vault);
    assert_eq!(loaded.fingerprint, report.fingerprint);
    assert_eq!(loaded.source, LoadSource::Primary);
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
    let (path, fp0) = create(&dir, &original);
    let original_bytes = fs::read(&path).unwrap();

    let loaded = load_vault_file(&path, PASS).unwrap();
    assert_eq!(loaded.fingerprint, fp0);
    let mut updated = loaded.vault;
    let new_id = updated.add_credential("added", "new-user", format!("{MARKER}-new"), None, None).unwrap();
    let first_id = original.iter().next().unwrap().id();
    updated.update_credential(first_id, CredentialUpdate::new().username("renamed")).unwrap();

    let report = save_vault_file(&path, &roomy_cover(), &updated, PASS, &fp0).expect("save");
    let backup = backup_path_for(&path).unwrap();
    assert_eq!(report.backup_path.as_deref(), Some(backup.as_path()));
    assert_eq!(report.fingerprint, fp_of_file(&path));
    assert_ne!(report.fingerprint, fp0);
    #[cfg(unix)]
    assert!(report.durability.is_synced());

    // Primary holds the updated vault, with every pre-existing credential.
    let reloaded = load_vault_file(&path, PASS).unwrap();
    assert_eq!(reloaded.fingerprint, report.fingerprint);
    assert_same_vault(&updated, &reloaded.vault);
    assert_eq!(reloaded.vault.get(new_id).unwrap().service(), "added");
    assert_eq!(reloaded.vault.get(first_id).unwrap().username(), "renamed");
    for cred in original.iter().skip(1) {
        assert_eq!(reloaded.vault.get(cred.id()).unwrap(), cred);
    }

    // Backup is a byte-exact copy of the previous valid image.
    assert_eq!(fs::read(&backup).unwrap(), original_bytes);
    assert_same_vault(&original, &load_vault_file(&backup, PASS).unwrap().vault);

    assert_eq!(dir.file_names(), vec!["vault.png".to_string(), "vault.png.bak".to_string()]);
    assert_no_plaintext_on_disk(&dir);
}

#[test]
fn successive_saves_keep_the_immediately_previous_version_as_backup() {
    let dir = TestDir::new();
    let (path, fp1) = create(&dir, &fixture_vault(1, 3));

    let mut v2 = load_vault_file(&path, PASS).unwrap().vault;
    v2.add_credential("second", "u", "p2", None, None).unwrap();
    let fp2 = save(&path, &v2, &fp1);
    let v2_bytes = fs::read(&path).unwrap();

    let mut v3 = load_vault_file(&path, PASS).unwrap().vault;
    v3.add_credential("third", "u", "p3", None, None).unwrap();
    save(&path, &v3, &fp2);

    assert_eq!(fs::read(backup_path_for(&path).unwrap()).unwrap(), v2_bytes);
    assert_same_vault(&v3, &load_vault_file(&path, PASS).unwrap().vault);
    assert!(dir.temp_files().is_empty());
}

#[cfg(unix)]
#[test]
fn written_images_and_lock_file_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TestDir::new();
    let (path, fp) = create(&dir, &fixture_vault(1, 4));
    save(&path, &fixture_vault(2, 4), &fp);
    for p in [path.clone(), backup_path_for(&path).unwrap(), lock_path_for(&path).unwrap()] {
        assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600, "{p:?}");
    }
}

// ---------------------------------------------------------------------
// Optimistic concurrency and locking
// ---------------------------------------------------------------------

#[test]
fn stale_fingerprint_is_rejected_and_leaves_primary_and_backup_unchanged() {
    let dir = TestDir::new();
    let (path, fp0) = create(&dir, &fixture_vault(2, 20));

    // Two "clients" load the same version.
    let a = load_vault_file(&path, PASS).unwrap();
    let b = load_vault_file(&path, PASS).unwrap();
    assert_eq!(a.fingerprint, fp0);

    // B saves first.
    let mut b_vault = b.vault;
    b_vault.add_credential("from-b", "u", "pb", None, None).unwrap();
    let fp_b = save(&path, &b_vault, &b.fingerprint);
    let primary_after_b = fs::read(&path).unwrap();
    let backup_after_b = fs::read(backup_path_for(&path).unwrap()).unwrap();

    // A's save, based on the stale version, must not overwrite B's work.
    let mut a_vault = a.vault;
    a_vault.add_credential("from-a", "u", "pa", None, None).unwrap();
    let err = save_vault_file(&path, &roomy_cover(), &a_vault, PASS, &a.fingerprint).unwrap_err();
    assert!(matches!(err, PersistError::Conflict), "{err:?}");
    assert_eq!(fs::read(&path).unwrap(), primary_after_b);
    assert_eq!(fs::read(backup_path_for(&path).unwrap()).unwrap(), backup_after_b);
    assert!(dir.temp_files().is_empty());

    // After reloading, A can merge and save with the current fingerprint.
    let reloaded = load_vault_file(&path, PASS).unwrap();
    assert_eq!(reloaded.fingerprint, fp_b);
    let mut merged = reloaded.vault;
    merged.add_credential("from-a", "u", "pa", None, None).unwrap();
    save(&path, &merged, &fp_b);
    assert_eq!(load_vault_file(&path, PASS).unwrap().vault.len(), 4);
}

#[test]
fn lock_ignoring_writer_mid_save_is_detected_as_conflict() {
    let rogue = fixture_vault(1, 99);
    for stage in [Stage::TempWritten, Stage::BackupTempWritten, Stage::BeforeReplace] {
        let dir = TestDir::new();
        let (path, fp0) = create(&dir, &fixture_vault(2, 21));
        let original_bytes = fs::read(&path).unwrap();

        // Rogue image: a valid vault written by "someone else".
        let rogue_bytes = embed_vault(&rogue, &roomy_cover(), PASS).unwrap();
        let mut hook = rogue_write_at(stage, path.clone(), rogue_bytes.clone());
        let err = save_inner(&path, &roomy_cover(), &fixture_vault(3, 21), PASS, &fp0, &mut hook).unwrap_err();
        assert!(matches!(err, PersistError::Conflict), "{stage:?}: {err:?}");

        // Our save never replaced the other writer's primary.
        assert_eq!(fs::read(&path).unwrap(), rogue_bytes, "{stage:?}");
        let backup = read_opt(&backup_path_for(&path).unwrap());
        if stage == Stage::BeforeReplace {
            // Conflict detected after the backup rename: the backup holds
            // the version we verified (documented limitation).
            assert_eq!(backup, Some(original_bytes), "{stage:?}");
        } else {
            assert_eq!(backup, None, "{stage:?}: backup must be untouched");
        }
        assert!(dir.temp_files().is_empty(), "{stage:?}");
    }
}

#[test]
fn held_lock_blocks_every_mutating_operation() {
    let dir = TestDir::new();
    let (path, fp) = create(&dir, &fixture_vault(1, 22));
    let before = fs::read(&path).unwrap();

    let other = fs::OpenOptions::new().read(true).write(true).open(lock_path_for(&path).unwrap()).unwrap();
    other.try_lock().expect("test takes the lock");

    let cover = roomy_cover();
    assert!(matches!(save_vault_file(&path, &cover, &fixture_vault(2, 22), PASS, &fp), Err(PersistError::Locked)));
    assert!(matches!(restore_vault_from_backup(&path, PASS), Err(PersistError::Locked)));
    assert!(matches!(cleanup_stale_temp_files(&path), Err(PersistError::Locked)));
    let other_path = dir.0.join("second.png");
    // A different vault name uses a different lock and is unaffected.
    let _ = create_vault_file(&other_path, &cover, &fixture_vault(1, 22), PASS).expect("other vault");
    fs::remove_file(&other_path).unwrap();
    fs::remove_file(dir.0.join(".second.png.lock")).unwrap();
    // Creating at the locked path is refused even though it would fail anyway.
    assert!(matches!(create_vault_file(&path, &cover, &fixture_vault(1, 22), PASS), Err(PersistError::Locked)));

    // Loads do not need the lock.
    assert_eq!(load_vault_file(&path, PASS).unwrap().fingerprint, fp);
    assert_eq!(fs::read(&path).unwrap(), before);
    assert!(dir.temp_files().is_empty());

    drop(other);
    save(&path, &fixture_vault(2, 22), &fp);
}

#[test]
fn backup_load_fingerprint_becomes_valid_after_restore() {
    let dir = TestDir::new();
    let v1 = fixture_vault(2, 23);
    let (path, fp1) = create(&dir, &v1);
    save(&path, &fixture_vault(3, 23), &fp1);
    fs::write(&path, b"damaged").unwrap();

    let loaded = load_vault_file_with_fallback(&path, PASS).unwrap();
    assert_eq!(loaded.source, LoadSource::Backup);
    // Saving straight over the damaged primary is a conflict, not an overwrite.
    let err = save_vault_file(&path, &roomy_cover(), &loaded.vault, PASS, &loaded.fingerprint).unwrap_err();
    assert!(matches!(err, PersistError::Conflict), "{err:?}");
    assert_eq!(fs::read(&path).unwrap(), b"damaged");

    let report = restore_vault_from_backup(&path, PASS).unwrap();
    assert_eq!(report.fingerprint, loaded.fingerprint);
    let mut v = loaded.vault;
    v.add_credential("after-restore", "u", "p", None, None).unwrap();
    save(&path, &v, &loaded.fingerprint);
    assert_eq!(load_vault_file(&path, PASS).unwrap().vault.len(), 3);
}

// ---------------------------------------------------------------------
// Wrong passphrase, corrupt / invalid images, input validation
// ---------------------------------------------------------------------

#[test]
fn wrong_passphrase_fails_to_load_and_save_changes_nothing() {
    let dir = TestDir::new();
    let (path, fp) = create(&dir, &fixture_vault(2, 5));
    let before = fs::read(&path).unwrap();

    let err = load_vault_file(&path, b"wrong-passphrase").unwrap_err();
    assert!(matches!(err, PersistError::Open(VaultImageError::ExtractFailed(_))), "{err:?}");

    let err = save_vault_file(&path, &roomy_cover(), &fixture_vault(3, 5), b"wrong-passphrase", &fp).unwrap_err();
    assert!(matches!(err, PersistError::ExistingVaultUnreadable(_)), "{err:?}");
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(dir.file_names(), vec!["vault.png".to_string()]);
    assert!(matches!(load_vault_file_with_fallback(&path, b"wrong-passphrase"), Err(PersistError::Open(_))));
}

#[test]
fn corrupt_or_invalid_images_fail_to_load() {
    let dir = TestDir::new();
    let (path, _) = create(&dir, &fixture_vault(2, 6));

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

    // Even with a matching fingerprint, saving over a corrupt primary is
    // refused (would otherwise rotate a corrupt image into the backup).
    let fp_of_corrupt = VaultFingerprint::of_image(b"");
    let err = save_vault_file(&path, &roomy_cover(), &fixture_vault(1, 6), PASS, &fp_of_corrupt).unwrap_err();
    assert!(matches!(err, PersistError::ExistingVaultUnreadable(_)), "{err:?}");
    assert_eq!(fs::read(&path).unwrap(), b"");
}

#[test]
fn hostile_dimensions_in_a_vault_file_are_rejected() {
    let dir = TestDir::new();
    let path = dir.vault_path();
    fs::write(&path, super::image_tests::png_header_only(60_000, 60_000)).unwrap();
    let err = load_vault_file(&path, PASS).unwrap_err();
    assert!(matches!(err, PersistError::Open(VaultImageError::ImageTooLarge { .. })), "{err:?}");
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
    let fp = VaultFingerprint::of_image(b"anything");

    assert!(matches!(load_vault_file(&path, PASS), Err(PersistError::NotFound)));
    assert!(matches!(load_vault_file_with_fallback(&path, PASS), Err(PersistError::NotFound)));
    assert!(matches!(save_vault_file(&path, &cover, &v, PASS, &fp), Err(PersistError::NotFound)));
    assert!(matches!(create_vault_file(&path, &cover, &v, b""), Err(PersistError::EmptyPassphrase)));
    assert!(matches!(save_vault_file(&path, &cover, &v, b"", &fp), Err(PersistError::EmptyPassphrase)));
    assert!(matches!(restore_vault_from_backup(&path, b""), Err(PersistError::EmptyPassphrase)));
    assert!(matches!(load_vault_file(Path::new("/"), PASS), Err(PersistError::InvalidPath)));
    assert!(matches!(create_vault_file(&dir.0.join(".."), &cover, &v, PASS), Err(PersistError::InvalidPath)));
    // A directory at the vault path is refused, not read.
    fs::create_dir(&path).unwrap();
    assert!(matches!(load_vault_file(&path, PASS), Err(PersistError::Io { .. })));
    fs::remove_dir(&path).unwrap();
    assert!(dir.file_names().is_empty());
}

// ---------------------------------------------------------------------
// Symlinks
// ---------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn symlinked_vault_backup_or_lock_paths_are_refused() {
    use std::os::unix::fs::symlink;

    // Primary is a symlink to a real vault elsewhere.
    let dir = TestDir::new();
    let real_dir = TestDir::new();
    let real = real_dir.vault_path();
    let fp = create_vault_file(&real, &roomy_cover(), &fixture_vault(1, 30), PASS).unwrap().fingerprint;
    let real_before = fs::read(&real).unwrap();
    let path = dir.vault_path();
    symlink(&real, &path).unwrap();

    assert!(matches!(load_vault_file(&path, PASS), Err(PersistError::SymlinkRefused)));
    assert!(matches!(load_vault_file_with_fallback(&path, PASS), Err(PersistError::SymlinkRefused)));
    let err = save_vault_file(&path, &roomy_cover(), &fixture_vault(2, 30), PASS, &fp).unwrap_err();
    assert!(matches!(err, PersistError::SymlinkRefused), "{err:?}");
    assert!(matches!(
        create_vault_file(&path, &roomy_cover(), &fixture_vault(1, 30), PASS),
        Err(PersistError::AlreadyExists)
    ));
    assert!(fs::symlink_metadata(&path).unwrap().file_type().is_symlink(), "link left in place");
    assert_eq!(fs::read(&real).unwrap(), real_before, "target untouched");
    assert!(dir.temp_files().is_empty());

    // Backup path is a symlink: save refused before anything is written.
    let dir2 = TestDir::new();
    let (path2, fp2) = create(&dir2, &fixture_vault(1, 31));
    let decoy = dir2.0.join("decoy");
    fs::write(&decoy, b"decoy").unwrap();
    symlink(&decoy, backup_path_for(&path2).unwrap()).unwrap();
    let before2 = fs::read(&path2).unwrap();
    let err = save_vault_file(&path2, &roomy_cover(), &fixture_vault(2, 31), PASS, &fp2).unwrap_err();
    assert!(matches!(err, PersistError::SymlinkRefused), "{err:?}");
    assert_eq!(fs::read(&path2).unwrap(), before2);
    assert_eq!(fs::read(&decoy).unwrap(), b"decoy");
    assert!(dir2.temp_files().is_empty());

    // Lock path is a symlink: refused.
    let dir3 = TestDir::new();
    let path3 = dir3.vault_path();
    symlink(&decoy, lock_path_for(&path3).unwrap()).unwrap();
    assert!(matches!(
        create_vault_file(&path3, &roomy_cover(), &fixture_vault(1, 32), PASS),
        Err(PersistError::SymlinkRefused)
    ));
    assert_eq!(fs::read(&decoy).unwrap(), b"decoy");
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
    let (path, fp) = create(&dir, &fixture_vault(2, 8));
    let before = fs::read(&path).unwrap();
    let err = save_vault_file(&path, &tiny, &fixture_vault(3, 8), PASS, &fp).unwrap_err();
    assert!(matches!(err, PersistError::Embed(_)), "{err:?}");
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(dir.file_names(), vec!["vault.png".to_string()]);
}

// ---------------------------------------------------------------------
// Interrupted / failed writes and durability reporting
// ---------------------------------------------------------------------

#[test]
fn failure_at_any_save_stage_preserves_the_previous_vault_and_cleans_up() {
    for stage in [Stage::TempWritten, Stage::BackupTempWritten, Stage::BeforeReplace] {
        let dir = TestDir::new();
        let v1 = fixture_vault(1, 9);
        let (path, fp1) = create(&dir, &v1);
        // Give it an existing backup so "unchanged backup" is observable.
        let original = fixture_vault(3, 9);
        let fp2 = save(&path, &original, &fp1);
        let before = fs::read(&path).unwrap();
        let backup_before = fs::read(backup_path_for(&path).unwrap()).unwrap();

        let err =
            save_inner(&path, &roomy_cover(), &fixture_vault(4, 99), PASS, &fp2, &mut fail_at(stage)).unwrap_err();
        assert!(matches!(err, PersistError::Io { .. }), "{stage:?}: {err:?}");

        assert_eq!(fs::read(&path).unwrap(), before, "{stage:?}: primary changed");
        assert_same_vault(&original, &load_vault_file(&path, PASS).unwrap().vault);
        let backup_after = fs::read(backup_path_for(&path).unwrap()).unwrap();
        if stage == Stage::BeforeReplace {
            // Interrupted between the backup rename and the primary rename:
            // backup now equals the (still current) primary; both valid.
            assert_eq!(backup_after, before, "{stage:?}: backup should hold the old primary");
        } else {
            assert_eq!(backup_after, backup_before, "{stage:?}: backup changed");
        }
        assert_same_vault(&original, &load_vault_file_with_fallback(&path, PASS).unwrap().vault);
        assert!(dir.temp_files().is_empty(), "{stage:?}: temp files left: {:?}", dir.all_names());
        assert_no_plaintext_on_disk(&dir);
    }
}

#[test]
fn directory_sync_failure_is_reported_but_the_save_completes() {
    let dir = TestDir::new();
    let (path, fp) = create(&dir, &fixture_vault(1, 24));
    let updated = fixture_vault(2, 24);
    let report = save_inner(&path, &roomy_cover(), &updated, PASS, &fp, &mut fail_at(Stage::DirSync)).expect("save");
    assert_eq!(report.durability, Durability::DirectoryNotSynced);
    assert!(!report.durability.is_synced());
    assert_eq!(report.fingerprint, fp_of_file(&path));
    assert_same_vault(&updated, &load_vault_file(&path, PASS).unwrap().vault);

    let dir2 = TestDir::new();
    let report = create_inner(&dir2.vault_path(), &roomy_cover(), &updated, PASS, &mut fail_at(Stage::DirSync))
        .expect("create");
    assert_eq!(report.durability, Durability::DirectoryNotSynced);
}

#[test]
fn corrupted_new_image_fails_verification_and_is_never_installed() {
    let dir = TestDir::new();
    let (path, fp) = create(&dir, &fixture_vault(3, 10));
    let before = fs::read(&path).unwrap();

    let err = save_inner(&path, &roomy_cover(), &fixture_vault(4, 10), PASS, &fp, &mut corrupt_at(Stage::TempWritten))
        .unwrap_err();
    assert!(matches!(err, PersistError::VerificationFailed), "{err:?}");
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(dir.file_names(), vec!["vault.png".to_string()], "no backup rotated, no temps left");
}

#[test]
fn corrupted_backup_copy_fails_verification_and_keeps_existing_backup() {
    let dir = TestDir::new();
    let (path, fp1) = create(&dir, &fixture_vault(1, 11));
    let fp2 = save(&path, &fixture_vault(2, 11), &fp1);
    let primary_before = fs::read(&path).unwrap();
    let backup_before = fs::read(backup_path_for(&path).unwrap()).unwrap();

    let err = save_inner(
        &path,
        &roomy_cover(),
        &fixture_vault(3, 11),
        PASS,
        &fp2,
        &mut corrupt_at(Stage::BackupTempWritten),
    )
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
        assert!(dir.file_names().is_empty(), "{stage:?}: {:?}", dir.all_names());
    }
}

#[test]
fn stale_temp_files_from_a_crash_are_ignored_and_cleaned_up() {
    let dir = TestDir::new();
    let original = fixture_vault(2, 13);
    let (path, fp) = create(&dir, &original);

    // Simulate a process killed mid-write: a truncated temp file.
    let partial = fs::read(&path).unwrap();
    fs::write(dir.0.join(".vault.png.tmp-deadbeefdeadbeef"), &partial[..partial.len() / 3]).unwrap();
    // Unrelated files must survive cleanup.
    fs::write(dir.0.join(".other.png.tmp-0000000000000000"), b"x").unwrap();
    fs::write(dir.0.join("notes.txt"), b"x").unwrap();

    assert_same_vault(&original, &load_vault_file(&path, PASS).unwrap().vault);
    save(&path, &original, &fp);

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
    let (path, fp1) = create(&dir, &v1);
    save(&path, &fixture_vault(3, 14), &fp1);

    // Primary gets damaged (e.g. by an external tool or disk error).
    fs::write(&path, b"damaged").unwrap();

    let loaded = load_vault_file_with_fallback(&path, PASS).expect("fallback");
    assert_eq!(loaded.source, LoadSource::Backup);
    assert_same_vault(&v1, &loaded.vault);
    assert_eq!(fs::read(&path).unwrap(), b"damaged", "fallback load must not modify files");

    let report = restore_vault_from_backup(&path, PASS).expect("restore");
    let quarantined = report.quarantined_primary.expect("damaged primary kept");
    assert_eq!(fs::read(&quarantined).unwrap(), b"damaged");
    assert_same_vault(&v1, &load_vault_file(&path, PASS).unwrap().vault);
    assert!(backup_path_for(&path).unwrap().exists(), "backup kept");
    assert!(dir.temp_files().is_empty());

    assert_eq!(load_vault_file_with_fallback(&path, PASS).unwrap().source, LoadSource::Primary);
    assert_no_plaintext_on_disk(&dir);
}

#[test]
fn missing_primary_can_be_restored_from_backup() {
    let dir = TestDir::new();
    let v1 = fixture_vault(2, 15);
    let (path, fp1) = create(&dir, &v1);
    save(&path, &fixture_vault(1, 15), &fp1);
    fs::remove_file(&path).unwrap();

    assert_eq!(load_vault_file_with_fallback(&path, PASS).unwrap().source, LoadSource::Backup);
    let report = restore_vault_from_backup(&path, PASS).unwrap();
    assert_eq!(report.quarantined_primary, None);
    assert_same_vault(&v1, &load_vault_file(&path, PASS).unwrap().vault);
}

#[test]
fn restore_refuses_to_overwrite_a_readable_primary_or_use_a_bad_backup() {
    let dir = TestDir::new();
    let (path, fp1) = create(&dir, &fixture_vault(1, 16));

    assert!(matches!(restore_vault_from_backup(&path, PASS), Err(PersistError::BackupMissing)));

    save(&path, &fixture_vault(2, 16), &fp1);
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
fn restore_keeps_a_primary_that_is_valid_under_another_passphrase() {
    let dir = TestDir::new();
    let (path, fp1) = create(&dir, &fixture_vault(1, 18));
    save(&path, &fixture_vault(2, 18), &fp1);
    // Primary replaced by a vault under a *different* passphrase.
    let other = embed_vault(&fixture_vault(5, 18), &roomy_cover(), b"other-passphrase").unwrap();
    fs::write(&path, &other).unwrap();

    let report = restore_vault_from_backup(&path, PASS).unwrap();
    let q = report.quarantined_primary.expect("kept");
    assert_eq!(fs::read(&q).unwrap(), other, "nothing lost");
    assert_eq!(open_vault(&fs::read(&q).unwrap(), b"other-passphrase").unwrap().len(), 5);
}

#[test]
fn interrupted_restore_leaves_primary_and_backup_intact() {
    for stage in [Stage::TempWritten, Stage::BeforeReplace] {
        let dir = TestDir::new();
        let v1 = fixture_vault(1, 17);
        let (path, fp1) = create(&dir, &v1);
        save(&path, &fixture_vault(2, 17), &fp1);
        let backup_bytes = fs::read(backup_path_for(&path).unwrap()).unwrap();
        fs::write(&path, b"damaged").unwrap();

        let err = restore_inner(&path, PASS, &mut fail_at(stage)).unwrap_err();
        assert!(matches!(err, PersistError::Io { .. }), "{err:?}");
        assert_eq!(fs::read(&path).unwrap(), b"damaged");
        assert_eq!(fs::read(backup_path_for(&path).unwrap()).unwrap(), backup_bytes);
        assert!(dir.temp_files().is_empty());
        // A later, uninterrupted restore still succeeds.
        let _ = restore_vault_from_backup(&path, PASS).unwrap();
        assert_same_vault(&v1, &load_vault_file(&path, PASS).unwrap().vault);
    }
}
