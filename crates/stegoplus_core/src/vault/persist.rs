//! File-based persistence for an encrypted vault image (Phase 3C-2).
//!
//! Builds on [`super::embed_vault`] / [`super::open_vault`]: the vault is
//! serialized, encrypted and embedded **entirely in memory**, and the only
//! bytes this module ever writes to disk are the resulting encrypted stego
//! PNG (or byte-for-byte copies of a previously valid encrypted PNG).
//! Plaintext `VLT1` data never reaches a file, temporary or otherwise.
//!
//! ## Files involved
//! For a vault at `dir/vault.png`:
//! - `dir/vault.png` — the primary encrypted vault image.
//! - `dir/vault.png.bak` — the previous valid encrypted image, kept by
//!   [`save_vault_file`] (one generation).
//! - `dir/.vault.png.tmp-<random>` — short-lived encrypted temp files
//!   created in the destination directory (so renames stay on one
//!   filesystem). Removed on every handled error path; a crash can leave
//!   one behind, which [`cleanup_stale_temp_files`] removes.
//! - `dir/vault.png.unreadable-<nanos>` — written only by
//!   [`restore_vault_from_backup`]: a copy of a primary that no longer
//!   opens, kept rather than deleted in case it is still valid under a
//!   different passphrase.
//!
//! ## Save protocol ([`save_vault_file`])
//! 1. Read the current primary and confirm it opens with `passphrase`
//!    (refuses to save otherwise — this also catches a mistyped
//!    passphrase that would otherwise produce a vault the user cannot
//!    open).
//! 2. Encrypt + embed the new vault in memory (capacity errors surface
//!    here, before anything is written).
//! 3. Write it to a new temp file, `fsync` it, reopen it from disk,
//!    decrypt, and check that every credential matches the input vault.
//! 4. Write the *old* primary bytes to a second temp file, `fsync`, read
//!    back and byte-compare, then rename it over `vault.png.bak`.
//! 5. Rename the verified temp file over `vault.png`, then `fsync` the
//!    directory.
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
//!   Unix, the directory is `fsync`ed after renames. On Apple platforms
//!   `fsync` does not force the drive's write cache (`F_FULLFSYNC` would),
//!   so a power loss shortly after a save may still lose it; the previous
//!   version stays recoverable via the backup in that case. Directory
//!   `fsync` is not attempted on non-Unix targets, and its failure is
//!   reported via [`SaveReport::directory_synced`] instead of failing a
//!   save whose rename already succeeded.
//! - **Read-back verification** reads through the OS page cache, so it
//!   proves the bytes the OS accepted are correct, not that they reached
//!   stable storage.
//! - **Single writer:** no file locking is performed. Callers must not
//!   run concurrent saves/restores on the same vault path, and must not
//!   call [`cleanup_stale_temp_files`] while a save is in flight.
//! - **Symlinks:** if the vault path is a symlink, a save replaces the
//!   link itself with a regular file.
//! - **No-replace create:** [`create_vault_file`] uses `hard_link` to
//!   place the file without overwriting; where hard links are
//!   unsupported (e.g. FAT/exFAT) it falls back to an existence check
//!   followed by `rename`, which is racy against a concurrent writer.
//!
//! ## Memory handling
//! This module holds no plaintext of its own: serialization/encryption
//! and decryption/parsing happen inside `embed_vault`/`open_vault` (see
//! [`super::image`]). Vaults decoded only for verification are dropped
//! immediately, which zeroizes their secret fields.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use rand::RngCore;
use thiserror::Error;

use super::{embed_vault, open_vault, Vault, VaultImageError};

/// Largest vault image file this module will read into memory. Bounds
/// allocation when pointed at an unexpectedly large or hostile file.
pub const MAX_VAULT_IMAGE_BYTES: u64 = 64 * 1024 * 1024;

const BACKUP_SUFFIX: &str = ".bak";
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

    #[error("a vault image already exists at the destination")]
    AlreadyExists,

    #[error("no vault image exists at the given path")]
    NotFound,

    #[error("no backup vault image exists")]
    BackupMissing,

    #[error("vault image file is {len} bytes, exceeding the maximum of {max}")]
    FileTooLarge { len: u64, max: u64 },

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

/// Outcome of a successful [`save_vault_file`] / [`create_vault_file`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveReport {
    /// Where the previous valid image was preserved (`None` for create).
    pub backup_path: Option<PathBuf>,
    /// Whether the containing directory was `fsync`ed after the final
    /// rename. `false` means the new image is in place but its directory
    /// entry may not yet be durable (see module docs).
    pub directory_synced: bool,
}

/// Which file [`load_vault_file_with_fallback`] opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadSource {
    Primary,
    Backup,
}

/// Outcome of a successful [`restore_vault_from_backup`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreReport {
    /// If a primary image existed (but did not open), where a copy of it
    /// was kept.
    pub quarantined_primary: Option<PathBuf>,
    pub directory_synced: bool,
}

/// The backup path used for the vault at `path` (`<path>.bak`).
pub fn backup_path_for(path: &Path) -> Result<PathBuf, PersistError> {
    let (dir, name) = split_path(path)?;
    Ok(dir.join(format!("{name}{BACKUP_SUFFIX}")))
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
pub fn load_vault_file(path: &Path, passphrase: &[u8]) -> Result<Vault, PersistError> {
    split_path(path)?;
    let bytes = read_capped(path)?;
    open_vault(&bytes, passphrase).map_err(PersistError::Open)
}

/// Opens the primary vault image, falling back to the backup if the
/// primary is missing or does not open. Never modifies any file; use
/// [`restore_vault_from_backup`] to repair the primary.
///
/// If both fail, the primary's error is returned (or
/// [`PersistError::NotFound`] when neither file exists). An I/O error
/// on the primary (e.g. permission denied) is returned immediately
/// without trying the backup.
///
/// A [`LoadSource::Backup`] result means the caller is looking at the
/// *previous* saved version; it should tell the user, since the most
/// recent changes are not in it.
pub fn load_vault_file_with_fallback(
    path: &Path,
    passphrase: &[u8],
) -> Result<(Vault, LoadSource), PersistError> {
    let primary_err = match load_vault_file(path, passphrase) {
        Ok(v) => return Ok((v, LoadSource::Primary)),
        Err(e @ (PersistError::InvalidPath | PersistError::Io { .. })) => return Err(e),
        Err(e) => e,
    };
    let backup = backup_path_for(path)?;
    match read_capped(&backup) {
        Ok(bytes) => match open_vault(&bytes, passphrase) {
            Ok(v) => Ok((v, LoadSource::Backup)),
            Err(_) => Err(primary_err),
        },
        Err(_) => Err(primary_err),
    }
}

/// Saves `vault` over the existing vault image at `path`, keeping the
/// previous image as `<path>.bak`. See the module docs for the exact
/// protocol and its guarantees.
///
/// The existing primary must open with `passphrase`; otherwise
/// [`PersistError::ExistingVaultUnreadable`] is returned and nothing is
/// changed. (Changing the master passphrase is not supported by this
/// function.)
pub fn save_vault_file(
    path: &Path,
    cover_png: &[u8],
    vault: &Vault,
    passphrase: &[u8],
) -> Result<SaveReport, PersistError> {
    save_inner(path, cover_png, vault, passphrase, &mut no_hook)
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
/// image data only. Must not run concurrently with a save. Returns the
/// number of files removed.
pub fn cleanup_stale_temp_files(path: &Path) -> Result<usize, PersistError> {
    let (dir, name) = split_path(path)?;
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
/// tamper with a file) to simulate an interrupted or failed write.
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
}

pub(crate) type Hook<'a> = dyn FnMut(Stage, &Path) -> io::Result<()> + 'a;

fn no_hook(_: Stage, _: &Path) -> io::Result<()> {
    Ok(())
}

fn hook_err(e: io::Error) -> PersistError {
    PersistError::Io { op: "complete the write (interrupted)", source: e }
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
    if exists_no_follow(path)? {
        return Err(PersistError::AlreadyExists);
    }

    let stego = embed_vault(vault, cover_png, passphrase).map_err(PersistError::Embed)?;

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
    let directory_synced = sync_dir(dir).is_ok();
    Ok(SaveReport { backup_path: None, directory_synced })
}

pub(crate) fn save_inner(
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
    let backup_path = dir.join(format!("{name}{BACKUP_SUFFIX}"));

    // 1. The current primary must be a valid vault under this passphrase.
    let existing = read_capped(path)?;
    drop(open_vault(&existing, passphrase).map_err(PersistError::ExistingVaultUnreadable)?);

    // 2. Build the new encrypted image in memory.
    let stego = embed_vault(vault, cover_png, passphrase).map_err(PersistError::Embed)?;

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
    backup_temp.persist_to(&backup_path)?;

    // 5. Atomically replace the primary with the verified new image.
    hook(Stage::BeforeReplace, path).map_err(hook_err)?;
    new_temp.persist_to(path)?;
    let directory_synced = sync_dir(dir).is_ok();

    Ok(SaveReport { backup_path: Some(backup_path), directory_synced })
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

    let backup = match read_capped(&backup_path) {
        Ok(b) => b,
        Err(PersistError::NotFound) => return Err(PersistError::BackupMissing),
        Err(e) => return Err(e),
    };
    drop(open_vault(&backup, passphrase).map_err(PersistError::Open)?);

    let mut quarantined_primary = None;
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
            let q_temp = TempFile::write_synced(dir, name, &primary)?;
            verify_bytes_file(q_temp.path(), &primary)?;
            q_temp.persist_to(&q)?;
            quarantined_primary = Some(q);
        }
        Err(PersistError::NotFound) => {}
        // Too large / unreadable for I/O reasons: don't guess, stop.
        Err(e) => return Err(e),
    }

    let temp = TempFile::write_synced(dir, name, &backup)?;
    hook(Stage::TempWritten, temp.path()).map_err(hook_err)?;
    verify_bytes_file(temp.path(), &backup)?;
    hook(Stage::BeforeReplace, path).map_err(hook_err)?;
    temp.persist_to(path)?;
    let directory_synced = sync_dir(dir).is_ok();

    Ok(RestoreReport { quarantined_primary, directory_synced })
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

/// Reads a whole file, refusing anything over [`MAX_VAULT_IMAGE_BYTES`].
fn read_capped(path: &Path) -> Result<Vec<u8>, PersistError> {
    // Refuse non-regular files (FIFOs, devices, directories) before
    // opening: opening a FIFO for reading can block indefinitely.
    match fs::metadata(path) {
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

/// `fsync`s a directory so renames within it are durable. Unix only; a
/// no-op error elsewhere (reported, not fatal).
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

/// A uniquely named temp file in the vault's directory, removed on drop
/// unless [`TempFile::persist_to`] renamed it into place.
struct TempFile {
    path: PathBuf,
    armed: bool,
}

impl TempFile {
    /// Creates a new temp file (exclusive create, owner-only permissions
    /// on Unix), writes `bytes`, and `fsync`s it.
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
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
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
