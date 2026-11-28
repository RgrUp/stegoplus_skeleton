//! File-based persistence for an encrypted vault image (Phase 3C-2,
//! hardened).
//!
//! Builds on [`super::embed_vault`] / [`super::open_vault`]: the vault is
//! serialized, encrypted and embedded **entirely in memory**, and the only
//! bytes this module ever writes to disk are the resulting encrypted stego
//! PNG (or byte-for-byte copies of a previously valid encrypted PNG).
//! Plaintext `VLT1` data never reaches a file, temporary or otherwise.
//!
//! ## Create vs. update
//! - [`create_vault_file`] only ever creates a new file; it never replaces
//!   one.
//! - [`save_vault_file`] only ever updates an existing vault, and requires
//!   the [`VaultFingerprint`] the caller got when it loaded (or last
//!   saved/created/restored) that vault. If the primary image on disk no
//!   longer has that fingerprint, the save is rejected with
//!   [`PersistError::Conflict`] and nothing is changed. There is no API
//!   that saves without a fingerprint, and conflicts are never retried by
//!   overwriting.
//!
//! A fingerprint is the SHA-256 of the *encrypted* image bytes. It is
//! never stored in the payload or the image; it only lives in the
//! caller's memory. It reveals nothing beyond what the (public)
//! ciphertext image already does.
//!
//! ## Files involved
//! For a vault at `dir/vault.png`:
//! - `dir/vault.png`: the primary encrypted vault image.
//! - `dir/vault.png.bak`: the previous valid encrypted image, kept by
//!   [`save_vault_file`] (one generation; each save replaces it).
//! - `dir/.vault.png.lock`: an empty lock file used for exclusive
//!   create/save/restore/cleanup. It is never deleted (deleting lock
//!   files reintroduces races); it holds no data.
//! - `dir/.vault.png.tmp-<random>`: short-lived encrypted temp files in
//!   the destination directory (so renames stay on one filesystem).
//!   Removed on every handled error path; a crash can leave one behind,
//!   which [`cleanup_stale_temp_files`] removes.
//! - `dir/vault.png.unreadable-<nanos>`: written only by
//!   [`restore_vault_from_backup`]: a copy of a primary that no longer
//!   opens, kept rather than deleted in case it is still valid under a
//!   different passphrase.
//!
//! ## Retention
//! Nothing in this module deletes backups or quarantine files on its own.
//! - `.bak` is replaced (not accumulated) on every successful save, so it
//!   always holds exactly the previous version. Until the next save it
//!   still contains credentials the user deleted or changed in the latest
//!   save (encrypted under the same passphrase).
//! - `*.unreadable-*` files accumulate, one per restore that found an
//!   unreadable primary. Deleting them is left to the user or a future,
//!   explicitly approved retention policy.
//!
//! ## Concurrency
//! Mutating operations take a non-blocking exclusive OS lock
//! (`File::try_lock`: `flock` on Unix, `LockFileEx` on Windows) on the
//! lock file and fail fast with [`PersistError::Locked`] if another
//! process (or another handle in this process) holds it. Loads do not
//! lock: replacement is by `rename`, so a reader sees either the old or
//! the new complete file.
//!
//! The lock is advisory: a writer that ignores it is not stopped. As a
//! second line of defence, the primary's fingerprint is re-checked just
//! before the backup is replaced and again just before the primary is
//! replaced. A lock-ignoring writer can still race in the gap between
//! that final check and the `rename`; this is not claimed to be closed.
//! Where the filesystem does not support locking (some network
//! filesystems), mutating operations fail with an I/O error rather than
//! proceeding unlocked.
//!
//! ## Save protocol ([`save_vault_file`])
//! 1. Take the lock. Read the current primary; reject with `Conflict` if
//!    its fingerprint differs from the caller's; confirm it opens with
//!    `passphrase` (catches a mistyped passphrase that would otherwise
//!    produce a vault the user cannot open).
//! 2. Encrypt and embed the new vault in memory. Capacity errors surface
//!    here, before anything is written.
//! 3. Write it to a new temp file, `fsync` it, reopen it from disk,
//!    decrypt it, and check that every credential matches the input vault.
//! 4. Write the old primary bytes to a second temp file, `fsync`, read
//!    back and byte-compare, re-check the primary fingerprint, rename it
//!    over `vault.png.bak`, and `fsync` the directory.
//! 5. Re-check the primary fingerprint, rename the verified temp file over
//!    `vault.png`, and `fsync` the directory.
//!
//! At every step at least one verified copy of the vault (old or new)
//! exists under its final name: the primary is never removed or
//! truncated; it is only ever replaced by `rename` with an already
//! verified file.
//!
//! ## Platform limitations (no stronger guarantees are claimed)
//! - **Atomic replace:** relies on `std::fs::rename`. On POSIX
//!   filesystems (Linux, macOS, iOS/APFS) replacing an existing file this
//!   way is atomic. On Windows it uses `MoveFileExW(REPLACE_EXISTING)`,
//!   which is *not* documented as atomic. Network and FUSE filesystems
//!   may not honour POSIX rename semantics.
//! - **Durability:** files are flushed with `File::sync_all` and, on
//!   Unix, the directory is `fsync`ed after each rename. On Apple
//!   platforms `fsync` does not force the drive's write cache
//!   (`F_FULLFSYNC` would), so a power loss shortly after a save may still
//!   lose it. The previous version stays recoverable via the backup in
//!   that case. Directory `fsync` is not attempted on non-Unix targets. A
//!   failed directory sync does not fail a save whose rename already
//!   succeeded; it is reported as [`Durability::DirectoryNotSynced`] in a
//!   `#[must_use]` report.
//! - **Read-back verification** reads through the OS page cache, so it
//!   proves the bytes the OS accepted are correct, not that they reached
//!   stable storage.
//! - **Symlinks:** a vault, backup, or lock path whose final component is
//!   a symbolic link is refused with [`PersistError::SymlinkRefused`]
//!   (symlinks in parent directories, e.g. `/var` -> `/private/var` on
//!   Apple platforms, are allowed).
//! - **No-replace create:** [`create_vault_file`] uses `hard_link` to
//!   place the file without overwriting; where hard links are unsupported
//!   (e.g. FAT/exFAT) it falls back to an existence check followed by
//!   `rename`, which is protected only by the lock.
//!
//! ## Memory handling
//! This module holds no plaintext of its own: serialization/encryption
//! and decryption/parsing happen inside `embed_vault`/`open_vault` (see
//! [`super::image`]). Vaults decoded only for verification are dropped
//! immediately, which zeroizes their password and notes fields.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use rand::RngCore;
use sha2::{Digest, Sha256};
use thiserror::Error;

use super::{embed_vault, open_vault, Vault, VaultImageError};

/// Largest vault image file this module will read into memory. Bounds
/// allocation when pointed at an unexpectedly large or hostile file.
pub const MAX_VAULT_IMAGE_BYTES: u64 = 64 * 1024 * 1024;

const BACKUP_SUFFIX: &str = ".bak";
const LOCK_SUFFIX: &str = ".lock";
const TEMP_MARKER: &str = ".tmp-";
const UNREADABLE_MARKER: &str = ".unreadable-";

/// Errors from vault image persistence.
///
/// Like [`VaultImageError`], variants that wrap a decryption failure do
/// not distinguish "wrong passphrase" from "corrupted image".
#[derive(Error, Debug)]
pub enum PersistError {
    #[error("the master passphrase must not be empty")]
    EmptyPassphrase,

    #[error("vault path must name a file inside a directory")]
    InvalidPath,

    #[error("refusing to use a vault, backup, or lock path that is a symbolic link")]
    SymlinkRefused,

    #[error("a vault image already exists at the destination")]
    AlreadyExists,

    #[error("no vault image exists at the given path")]
    NotFound,

    #[error("no backup vault image exists")]
    BackupMissing,

    #[error("vault image file is {len} bytes, exceeding the maximum of {max}")]
    FileTooLarge { len: u64, max: u64 },

    /// Another process (or handle) holds the vault lock. Nothing was
    /// changed; retry later.
    #[error("the vault is locked by another writer")]
    Locked,

    /// The primary image is not the version the caller loaded: someone
    /// else saved (or restored) it since. Nothing was changed. Reload,
    /// merge, and save again with the new fingerprint.
    #[error("the vault was changed since it was loaded; reload before saving")]
    Conflict,

    /// Encrypting/embedding the new vault failed (e.g. the cover image
    /// is too small). Nothing was written.
    #[error("could not build the encrypted vault image: {0}")]
    Embed(#[source] VaultImageError),

    /// The vault image could not be opened (wrong passphrase, corrupted
    /// image, or not a vault).
    #[error("could not open the vault image: {0}")]
    Open(#[source] VaultImageError),

    /// [`save_vault_file`] refused to replace a primary image that does
    /// not open with the supplied passphrase. Nothing was changed.
    #[error("the existing vault image does not open with this passphrase; refusing to replace it: {0}")]
    ExistingVaultUnreadable(#[source] VaultImageError),

    /// [`restore_vault_from_backup`] refused because the primary image
    /// still opens with the supplied passphrase.
    #[error("the primary vault image is readable; refusing to overwrite it with the backup")]
    PrimaryIsReadable,

    /// A freshly written file did not read back as expected. Nothing was
    /// replaced.
    #[error("verification of the newly written vault image failed")]
    VerificationFailed,

    #[error("I/O error while trying to {op}: {source}")]
    Io {
        op: &'static str,
        #[source]
        source: io::Error,
    },
}

fn io_err(op: &'static str) -> impl FnOnce(io::Error) -> PersistError {
    move |source| PersistError::Io { op, source }
}

/// SHA-256 of an encrypted vault image file's bytes: identifies the exact
/// on-disk version a caller loaded, for optimistic concurrency checks.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct VaultFingerprint([u8; 32]);

impl VaultFingerprint {
    /// Fingerprint of the given encrypted image bytes.
    pub fn of_image(bytes: &[u8]) -> Self {
        VaultFingerprint(Sha256::digest(bytes).into())
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for VaultFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VaultFingerprint(")?;
        for b in &self.0[..8] {
            write!(f, "{b:02x}")?;
        }
        write!(f, "…)")
    }
}

/// Whether the directory entries changed by an operation were `fsync`ed.
#[must_use = "a save may not be durable yet; check or surface the durability result"]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Durability {
    /// Every rename was followed by a successful directory `fsync`.
    Synced,
    /// The new file is in place and readable, but at least one directory
    /// `fsync` failed or is unsupported on this platform, so after a power
    /// loss the previous version may reappear.
    DirectoryNotSynced,
}

impl Durability {
    pub fn is_synced(self) -> bool {
        self == Durability::Synced
    }
}

/// A vault opened from disk, with the fingerprint needed to save it back.
#[derive(Debug)]
pub struct LoadedVault {
    pub vault: Vault,
    /// Fingerprint of the file the vault was read from. For a
    /// [`LoadSource::Backup`] load this is the backup's fingerprint, which
    /// becomes the primary's after [`restore_vault_from_backup`].
    pub fingerprint: VaultFingerprint,
    pub source: LoadSource,
}

/// Which file a load opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadSource {
    Primary,
    /// The previous version: the most recent changes are not in it.
    Backup,
}

/// Outcome of a successful [`save_vault_file`] / [`create_vault_file`].
#[must_use = "contains the new fingerprint (needed for the next save) and the durability result"]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveReport {
    /// Fingerprint of the newly written primary; pass it to the next save.
    pub fingerprint: VaultFingerprint,
    /// Where the previous valid image was preserved (`None` for create).
    pub backup_path: Option<PathBuf>,
    pub durability: Durability,
}

/// Outcome of a successful [`restore_vault_from_backup`].
#[must_use = "contains the new fingerprint (needed for the next save) and the durability result"]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreReport {
    /// Fingerprint of the restored primary (equal to the backup's).
    pub fingerprint: VaultFingerprint,
    /// If a primary image existed (but did not open), where a copy of it
    /// was kept.
    pub quarantined_primary: Option<PathBuf>,
    pub durability: Durability,
}

/// The backup path used for the vault at `path` (`<path>.bak`).
pub fn backup_path_for(path: &Path) -> Result<PathBuf, PersistError> {
    let (dir, name) = split_path(path)?;
    Ok(dir.join(format!("{name}{BACKUP_SUFFIX}")))
}

/// The lock-file path used for the vault at `path` (`.<name>.lock`).
pub fn lock_path_for(path: &Path) -> Result<PathBuf, PersistError> {
    let (dir, name) = split_path(path)?;
    Ok(dir.join(format!(".{name}{LOCK_SUFFIX}")))
}

// ---------------------------------------------------------------------
// Public operations
// ---------------------------------------------------------------------

/// Creates a new encrypted vault image at `path` from `cover_png` and
/// `vault`. Fails with [`PersistError::AlreadyExists`] rather than
/// overwriting anything.
pub fn create_vault_file(
    path: &Path,
    cover_png: &[u8],
    vault: &Vault,
    passphrase: &[u8],
) -> Result<SaveReport, PersistError> {
    create_inner(path, cover_png, vault, passphrase, &mut no_hook)
}

/// Opens the primary vault image at `path`.
pub fn load_vault_file(path: &Path, passphrase: &[u8]) -> Result<LoadedVault, PersistError> {
    load_primary_with_image(path, passphrase).map(|(loaded, _)| loaded)
}

/// [`load_vault_file`], also returning the encrypted image bytes that were
/// opened (the exact bytes the fingerprint was computed from). Used by the
/// FFI session, which re-embeds into that image on save.
pub(crate) fn load_primary_with_image(path: &Path, passphrase: &[u8]) -> Result<(LoadedVault, Vec<u8>), PersistError> {
    split_path(path)?;
    let bytes = read_capped(path)?;
    let vault = open_vault(&bytes, passphrase).map_err(PersistError::Open)?;
    let fingerprint = VaultFingerprint::of_image(&bytes);
    Ok((LoadedVault { vault, fingerprint, source: LoadSource::Primary }, bytes))
}

/// Opens the primary vault image, falling back to the backup if the
/// primary is missing or does not open. Never modifies any file; use
/// [`restore_vault_from_backup`] to repair the primary.
///
/// If both fail, the primary's error is returned (or
/// [`PersistError::NotFound`] when neither file exists). An I/O error
/// on the primary (e.g. permission denied) or a symlinked primary is
/// returned immediately without trying the backup.
///
/// A [`LoadSource::Backup`] result means the caller is looking at the
/// *previous* saved version; it should tell the user, since the most
/// recent changes are not in it. Saving it requires restoring first (its
/// fingerprint will not match the current primary).
/// Reads the vault image at `path` exactly as stored (for export) and
/// checks that it is the version identified by `expected`, the fingerprint
/// of the image the caller last loaded or saved. Read-only: no lock is
/// taken (saves replace the file by atomic `rename`, so a reader sees one
/// complete version) and nothing is decoded or written. A file that
/// differs from `expected` fails with [`PersistError::Conflict`].
pub(crate) fn read_saved_image(path: &Path, expected: &VaultFingerprint) -> Result<Vec<u8>, PersistError> {
    split_path(path)?;
    let bytes = read_capped(path)?;
    if VaultFingerprint::of_image(&bytes) != *expected {
        return Err(PersistError::Conflict);
    }
    Ok(bytes)
}

pub fn load_vault_file_with_fallback(path: &Path, passphrase: &[u8]) -> Result<LoadedVault, PersistError> {
    load_with_fallback_with_image(path, passphrase).map(|(loaded, _)| loaded)
}

/// [`load_vault_file_with_fallback`], also returning the encrypted image
/// bytes that were opened (primary or backup).
pub(crate) fn load_with_fallback_with_image(
    path: &Path,
    passphrase: &[u8],
) -> Result<(LoadedVault, Vec<u8>), PersistError> {
    let primary_err = match load_primary_with_image(path, passphrase) {
        Ok(v) => return Ok(v),
        Err(e @ (PersistError::InvalidPath | PersistError::SymlinkRefused | PersistError::Io { .. })) => {
            return Err(e)
        }
        Err(e) => e,
    };
    let backup = backup_path_for(path)?;
    match read_capped(&backup) {
        Ok(bytes) => match open_vault(&bytes, passphrase) {
            Ok(vault) => {
                let fingerprint = VaultFingerprint::of_image(&bytes);
                Ok((LoadedVault { vault, fingerprint, source: LoadSource::Backup }, bytes))
            }
            Err(_) => Err(primary_err),
        },
        Err(_) => Err(primary_err),
    }
}

/// Saves `vault` over the existing vault image at `path`, keeping the
/// previous image as `<path>.bak`. See the module docs for the exact
/// protocol and its guarantees.
///
/// `expected` must be the fingerprint from the [`LoadedVault`] /
/// [`SaveReport`] / [`RestoreReport`] the caller's copy of the vault came
/// from. If the primary on disk no longer matches it,
/// [`PersistError::Conflict`] is returned and nothing is changed.
///
/// The existing primary must also open with `passphrase`; otherwise
/// [`PersistError::ExistingVaultUnreadable`] is returned and nothing is
/// changed. (Changing the master passphrase is not supported.)
pub fn save_vault_file(
    path: &Path,
    cover_png: &[u8],
    vault: &Vault,
    passphrase: &[u8],
    expected: &VaultFingerprint,
) -> Result<SaveReport, PersistError> {
    save_inner(path, cover_png, vault, passphrase, expected, &mut no_hook)
}

/// Replaces an unreadable or missing primary vault image with the
/// backup, after verifying the backup opens with `passphrase`.
///
/// Refuses with [`PersistError::PrimaryIsReadable`] if the primary still
/// opens. A primary that exists but does not open is copied to
/// `<path>.unreadable-<nanos>` first, never deleted. The backup itself is
/// left in place.
pub fn restore_vault_from_backup(path: &Path, passphrase: &[u8]) -> Result<RestoreReport, PersistError> {
    restore_inner(path, passphrase, &mut no_hook)
}

/// Removes leftover `.<name>.tmp-*` files for the vault at `path` (left
/// behind only if a process was killed mid-save). They contain encrypted
/// image data only. Takes the vault lock, so it cannot remove the temp
/// file of a save in progress (returns [`PersistError::Locked`] instead).
/// Returns the number of files removed.
pub fn cleanup_stale_temp_files(path: &Path) -> Result<usize, PersistError> {
    let (dir, name) = split_path(path)?;
    let _lock = VaultLock::acquire(dir, name)?;
    let prefix = format!(".{name}{TEMP_MARKER}");
    let mut removed = 0;
    for entry in fs::read_dir(dir).map_err(io_err("list the vault directory"))? {
        let entry = entry.map_err(io_err("list the vault directory"))?;
        let file_name = entry.file_name();
        let Some(file_name) = file_name.to_str() else { continue };
        if !file_name.starts_with(&prefix) {
            continue;
        }
        let file_type = entry.file_type().map_err(io_err("inspect a temp file"))?;
        if !file_type.is_file() {
            continue;
        }
        fs::remove_file(entry.path()).map_err(io_err("remove a stale temp file"))?;
        removed += 1;
    }
    if removed > 0 {
        let _ = sync_dir(dir);
    }
    Ok(removed)
}

// ---------------------------------------------------------------------
// Implementation (hook-instrumented so tests can inject failures)
// ---------------------------------------------------------------------

/// Points in the write protocols where tests may inject a failure (or
/// tamper with a file) to simulate an interrupted or failed write, or a
/// concurrent writer that ignores the lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    /// New image written and synced to a temp file (path = temp file),
    /// before it is read back and verified.
    TempWritten,
    /// Backup temp written and synced (path = backup temp file), before
    /// it is verified and renamed over the backup.
    BackupTempWritten,
    /// Backup in place, verified temp about to be renamed over the
    /// primary (path = primary).
    BeforeReplace,
    /// About to `fsync` the directory (path = directory). An error here
    /// simulates a failed directory sync.
    DirSync,
}

pub(crate) type Hook<'a> = dyn FnMut(Stage, &Path) -> io::Result<()> + 'a;

fn no_hook(_: Stage, _: &Path) -> io::Result<()> {
    Ok(())
}

fn hook_err(e: io::Error) -> PersistError {
    PersistError::Io { op: "complete the write (interrupted)", source: e }
}

fn sync_dir_hooked(dir: &Path, hook: &mut Hook<'_>) -> bool {
    hook(Stage::DirSync, dir).is_ok() && sync_dir(dir).is_ok()
}

fn durability(all_synced: bool) -> Durability {
    if all_synced {
        Durability::Synced
    } else {
        Durability::DirectoryNotSynced
    }
}

pub(crate) fn create_inner(
    path: &Path,
    cover_png: &[u8],
    vault: &Vault,
    passphrase: &[u8],
    hook: &mut Hook<'_>,
) -> Result<SaveReport, PersistError> {
    if passphrase.is_empty() {
        return Err(PersistError::EmptyPassphrase);
    }
    let (dir, name) = split_path(path)?;
    let _lock = VaultLock::acquire(dir, name)?;
    if exists_no_follow(path)? {
        return Err(PersistError::AlreadyExists);
    }

    let stego = embed_vault(vault, cover_png, passphrase).map_err(PersistError::Embed)?;
    let fingerprint = VaultFingerprint::of_image(&stego);

    let temp = TempFile::write_synced(dir, name, &stego)?;
    hook(Stage::TempWritten, temp.path()).map_err(hook_err)?;
    verify_vault_file(temp.path(), passphrase, vault)?;
    hook(Stage::BeforeReplace, path).map_err(hook_err)?;

    // Place without overwriting: hard_link fails atomically if `path`
    // exists. Fall back to check+rename where hard links are unsupported.
    match fs::hard_link(temp.path(), path) {
        Ok(()) => drop(temp), // TempFile's Drop removes the extra link.
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Err(PersistError::AlreadyExists),
        Err(_) => {
            if exists_no_follow(path)? {
                return Err(PersistError::AlreadyExists);
            }
            temp.persist_to(path)?;
        }
    }
    let synced = sync_dir_hooked(dir, hook);
    Ok(SaveReport { fingerprint, backup_path: None, durability: durability(synced) })
}

pub(crate) fn save_inner(
    path: &Path,
    cover_png: &[u8],
    vault: &Vault,
    passphrase: &[u8],
    expected: &VaultFingerprint,
    hook: &mut Hook<'_>,
) -> Result<SaveReport, PersistError> {
    if passphrase.is_empty() {
        return Err(PersistError::EmptyPassphrase);
    }
    let (dir, name) = split_path(path)?;
    let backup_path = dir.join(format!("{name}{BACKUP_SUFFIX}"));
    let _lock = VaultLock::acquire(dir, name)?;
    ensure_not_symlink(&backup_path)?;

    // 1. The current primary must be the version the caller loaded, and a
    //    valid vault under this passphrase.
    let existing = read_capped(path)?;
    if VaultFingerprint::of_image(&existing) != *expected {
        return Err(PersistError::Conflict);
    }
    drop(open_vault(&existing, passphrase).map_err(PersistError::ExistingVaultUnreadable)?);

    // 2. Build the new encrypted image in memory.
    let stego = embed_vault(vault, cover_png, passphrase).map_err(PersistError::Embed)?;
    let fingerprint = VaultFingerprint::of_image(&stego);

    // 3. Write + sync + verify the new image in a temp file.
    let new_temp = TempFile::write_synced(dir, name, &stego)?;
    hook(Stage::TempWritten, new_temp.path()).map_err(hook_err)?;
    verify_vault_file(new_temp.path(), passphrase, vault)?;

    // 4. Preserve the previous valid image as the backup (via its own
    //    verified temp file, so an existing backup is only replaced by a
    //    complete copy).
    let backup_temp = TempFile::write_synced(dir, name, &existing)?;
    hook(Stage::BackupTempWritten, backup_temp.path()).map_err(hook_err)?;
    verify_bytes_file(backup_temp.path(), &existing)?;
    ensure_primary_unchanged(path, expected)?;
    ensure_not_symlink(&backup_path)?;
    backup_temp.persist_to(&backup_path)?;
    let backup_synced = sync_dir_hooked(dir, hook);

    // 5. Atomically replace the primary with the verified new image.
    hook(Stage::BeforeReplace, path).map_err(hook_err)?;
    ensure_primary_unchanged(path, expected)?;
    new_temp.persist_to(path)?;
    let primary_synced = sync_dir_hooked(dir, hook);

    Ok(SaveReport {
        fingerprint,
        backup_path: Some(backup_path),
        durability: durability(backup_synced && primary_synced),
    })
}

pub(crate) fn restore_inner(
    path: &Path,
    passphrase: &[u8],
    hook: &mut Hook<'_>,
) -> Result<RestoreReport, PersistError> {
    if passphrase.is_empty() {
        return Err(PersistError::EmptyPassphrase);
    }
    let (dir, name) = split_path(path)?;
    let backup_path = dir.join(format!("{name}{BACKUP_SUFFIX}"));
    let _lock = VaultLock::acquire(dir, name)?;

    let backup = match read_capped(&backup_path) {
        Ok(b) => b,
        Err(PersistError::NotFound) => return Err(PersistError::BackupMissing),
        Err(e) => return Err(e),
    };
    drop(open_vault(&backup, passphrase).map_err(PersistError::Open)?);

    let mut quarantined_primary = None;
    let mut all_synced = true;
    match read_capped(path) {
        Ok(primary) => {
            if open_vault(&primary, passphrase).is_ok() {
                return Err(PersistError::PrimaryIsReadable);
            }
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let q = dir.join(format!("{name}{UNREADABLE_MARKER}{nanos}"));
            if exists_no_follow(&q)? {
                return Err(PersistError::AlreadyExists);
            }
            let q_temp = TempFile::write_synced(dir, name, &primary)?;
            verify_bytes_file(q_temp.path(), &primary)?;
            q_temp.persist_to(&q)?;
            all_synced &= sync_dir_hooked(dir, hook);
            quarantined_primary = Some(q);
        }
        Err(PersistError::NotFound) => {}
        // Symlink / too large / unreadable for I/O reasons: don't guess, stop.
        Err(e) => return Err(e),
    }

    let temp = TempFile::write_synced(dir, name, &backup)?;
    hook(Stage::TempWritten, temp.path()).map_err(hook_err)?;
    verify_bytes_file(temp.path(), &backup)?;
    hook(Stage::BeforeReplace, path).map_err(hook_err)?;
    temp.persist_to(path)?;
    all_synced &= sync_dir_hooked(dir, hook);

    Ok(RestoreReport {
        fingerprint: VaultFingerprint::of_image(&backup),
        quarantined_primary,
        durability: durability(all_synced),
    })
}

// ---------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------

/// Splits `path` into (parent directory, UTF-8 file name). An empty
/// parent (a bare file name) means the current directory.
fn split_path(path: &Path) -> Result<(&Path, &str), PersistError> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .ok_or(PersistError::InvalidPath)?;
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    Ok((dir, name))
}

fn exists_no_follow(path: &Path) -> Result<bool, PersistError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(PersistError::Io { op: "check whether the vault image exists", source: e }),
    }
}

/// Fails with [`PersistError::SymlinkRefused`] if `path` itself is a
/// symbolic link (a missing path is fine).
fn ensure_not_symlink(path: &Path) -> Result<(), PersistError> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(PersistError::SymlinkRefused),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(PersistError::Io { op: "inspect a vault path", source: e }),
    }
}

/// Re-reads the primary and fails with [`PersistError::Conflict`] if it no
/// longer has the `expected` fingerprint (or has disappeared).
fn ensure_primary_unchanged(path: &Path, expected: &VaultFingerprint) -> Result<(), PersistError> {
    match read_capped(path) {
        Ok(bytes) if VaultFingerprint::of_image(&bytes) == *expected => Ok(()),
        Ok(_) | Err(PersistError::NotFound) | Err(PersistError::FileTooLarge { .. }) => Err(PersistError::Conflict),
        Err(e) => Err(e),
    }
}

/// Reads a whole regular file, refusing symlinks, non-regular files
/// (FIFOs, devices, directories: opening a FIFO can block indefinitely),
/// and anything over [`MAX_VAULT_IMAGE_BYTES`].
fn read_capped(path: &Path) -> Result<Vec<u8>, PersistError> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => return Err(PersistError::SymlinkRefused),
        Ok(m) if m.is_file() => {}
        Ok(_) => {
            return Err(PersistError::Io {
                op: "open the vault image",
                source: io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"),
            })
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(PersistError::NotFound),
        Err(e) => return Err(PersistError::Io { op: "inspect the vault image", source: e }),
    }
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(PersistError::NotFound),
        Err(e) => return Err(PersistError::Io { op: "open the vault image", source: e }),
    };
    let len = file.metadata().map_err(io_err("inspect the vault image"))?.len();
    if len > MAX_VAULT_IMAGE_BYTES {
        return Err(PersistError::FileTooLarge { len, max: MAX_VAULT_IMAGE_BYTES });
    }
    let mut buf = Vec::with_capacity(len as usize);
    file.take(MAX_VAULT_IMAGE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(io_err("read the vault image"))?;
    if buf.len() as u64 > MAX_VAULT_IMAGE_BYTES {
        return Err(PersistError::FileTooLarge { len: buf.len() as u64, max: MAX_VAULT_IMAGE_BYTES });
    }
    Ok(buf)
}

/// Reopens `path`, decrypts it, and checks it holds exactly `expected`.
fn verify_vault_file(path: &Path, passphrase: &[u8], expected: &Vault) -> Result<(), PersistError> {
    let bytes = read_capped(path).map_err(|_| PersistError::VerificationFailed)?;
    let reopened = open_vault(&bytes, passphrase).map_err(|_| PersistError::VerificationFailed)?;
    if vaults_equal(&reopened, expected) {
        Ok(())
    } else {
        Err(PersistError::VerificationFailed)
    }
}

/// Reopens `path` and checks its bytes equal `expected`.
fn verify_bytes_file(path: &Path, expected: &[u8]) -> Result<(), PersistError> {
    match read_capped(path) {
        Ok(bytes) if bytes == expected => Ok(()),
        _ => Err(PersistError::VerificationFailed),
    }
}

fn vaults_equal(a: &Vault, b: &Vault) -> bool {
    a.len() == b.len() && a.iter().all(|cred| b.get(cred.id()).map(|other| other == cred).unwrap_or(false))
}

/// `fsync`s a directory so renames within it are durable. Unix only;
/// reported as unsupported elsewhere.
fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Err(io::Error::new(io::ErrorKind::Unsupported, "directory fsync not supported on this platform"))
    }
}

fn owner_only(opts: &mut OpenOptions) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = opts;
}

/// Exclusive advisory lock on `.<name>.lock`, released on drop (when the
/// file handle closes). The lock file itself is never removed.
struct VaultLock {
    _file: File,
}

impl VaultLock {
    fn acquire(dir: &Path, name: &str) -> Result<Self, PersistError> {
        let path = dir.join(format!(".{name}{LOCK_SUFFIX}"));
        ensure_not_symlink(&path)?;
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        owner_only(&mut opts);
        let file = opts.open(&path).map_err(io_err("open the vault lock file"))?;
        match file.try_lock() {
            Ok(()) => Ok(VaultLock { _file: file }),
            Err(fs::TryLockError::WouldBlock) => Err(PersistError::Locked),
            Err(fs::TryLockError::Error(e)) => Err(PersistError::Io { op: "lock the vault", source: e }),
        }
    }
}

/// A uniquely named temp file in the vault's directory, removed on drop
/// unless [`TempFile::persist_to`] renamed it into place.
struct TempFile {
    path: PathBuf,
    armed: bool,
}

impl TempFile {
    /// Creates a new temp file (exclusive create, which never follows a
    /// symlink; owner-only permissions on Unix), writes `bytes`, and
    /// `fsync`s it.
    fn write_synced(dir: &Path, name: &str, bytes: &[u8]) -> Result<Self, PersistError> {
        let mut file = None;
        let mut path = PathBuf::new();
        for _ in 0..8 {
            let mut rnd = [0u8; 8];
            rand::thread_rng().fill_bytes(&mut rnd);
            let suffix: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
            path = dir.join(format!(".{name}{TEMP_MARKER}{suffix}"));
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            owner_only(&mut opts);
            match opts.open(&path) {
                Ok(f) => {
                    file = Some(f);
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(PersistError::Io { op: "create a temp file", source: e }),
            }
        }
        let mut file = file.ok_or(PersistError::Io {
            op: "create a temp file",
            source: io::Error::new(io::ErrorKind::AlreadyExists, "temp file name collisions"),
        })?;
        // From here on, the guard removes the file on any error.
        let guard = TempFile { path, armed: true };
        file.write_all(bytes).map_err(io_err("write the temp file"))?;
        file.sync_all().map_err(io_err("sync the temp file"))?;
        Ok(guard)
    }

    fn path(&self) -> &Path {
        &self.path
    }

    /// Atomically renames the temp file over `dest` (see module docs for
    /// platform caveats). On failure the temp file is removed.
    fn persist_to(mut self, dest: &Path) -> Result<(), PersistError> {
        fs::rename(&self.path, dest).map_err(io_err("move the verified image into place"))?;
        self.armed = false;
        Ok(())
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}
