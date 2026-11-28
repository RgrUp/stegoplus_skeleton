//! An unlocked vault backed by a vault image file (Phase 3F).
//!
//! [`VaultSession`] is the one Rust-level session used by every front end:
//! the iOS C interface (`crate::ffi_vault`), the desktop app and the CLI.
//! It contains no cryptography, serialization or file-writing logic of its
//! own: it holds the state the Phase 3C persistence functions need between
//! calls and passes it to them, so their fingerprint (stale-write) checks,
//! exclusive lock, verified atomic replace and encrypted `.bak` backup all
//! apply unchanged.
//!
//! A session holds:
//! * the vault file path;
//! * the master passphrase, in a zeroizing buffer (every save derives a
//!   fresh scrypt key, so the passphrase itself is needed); wiped on drop;
//! * the decrypted [`Vault`] (passwords and notes in zeroizing storage);
//! * the [`VaultFingerprint`] of the image it was loaded from or last saved
//!   as, passed to every save;
//! * the cover PNG used for saves: for a vault created in this session, the
//!   clean cover the caller supplied; otherwise the encrypted image that was
//!   opened. Embedding writes fixed LSB positions, so re-embedding into the
//!   previous vault image only overwrites them. The clean cover is never
//!   stored on disk;
//! * whether it was loaded from the backup (then it is read-only until
//!   [`VaultSession::restore_backup`]).
//!
//! Dropping the session locks the vault. Nothing here logs.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use super::persist::{load_with_fallback_with_image, read_saved_image};
use super::{
    backup_path_for, cleanup_stale_temp_files, create_vault_file, lock_path_for,
    restore_vault_from_backup, save_vault_file, Durability, LoadSource, PersistError, Vault,
    VaultFingerprint,
};

/// Errors from [`VaultSession`] operations.
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    /// The session was opened from the backup (the latest vault image could
    /// not be read). It cannot be saved or exported until
    /// [`VaultSession::restore_backup`] makes the backup current again.
    #[error("this vault was opened from its backup and is read-only until the backup is restored")]
    ReadOnlyBackup,
    /// Export destination is the open vault file, its backup or lock file.
    #[error("an export can't replace the open vault file, its backup or its lock file")]
    ExportOntoVault,
    /// Export destination exists and replacing it was not requested.
    #[error("the export destination already exists")]
    ExportExists,
    /// Writing the export failed; no partial file is left under its name.
    #[error("the export could not be written: {0}")]
    ExportIo(#[source] io::Error),
    #[error(transparent)]
    Persist(#[from] PersistError),
}

/// An unlocked vault and the state needed to save it safely.
pub struct VaultSession {
    path: PathBuf,
    passphrase: Zeroizing<Vec<u8>>,
    vault: Vault,
    fingerprint: VaultFingerprint,
    cover: Vec<u8>,
    source: LoadSource,
}

impl VaultSession {
    /// Creates a new, empty vault image at `path` from the PNG `cover_png`,
    /// sealed with `passphrase`, and returns it unlocked. Never replaces an
    /// existing file ([`PersistError::AlreadyExists`]).
    pub fn create(
        path: impl Into<PathBuf>,
        cover_png: &[u8],
        passphrase: &[u8],
    ) -> Result<Self, PersistError> {
        let path = path.into();
        let passphrase = Zeroizing::new(passphrase.to_vec());
        let vault = Vault::new();
        let report = create_vault_file(&path, cover_png, &vault, &passphrase)?;
        Ok(VaultSession {
            path,
            passphrase,
            vault,
            fingerprint: report.fingerprint,
            cover: cover_png.to_vec(),
            source: LoadSource::Primary,
        })
    }

    /// Opens and decrypts the vault image at `path`. If the primary image is
    /// missing or does not open but the encrypted backup does, the session
    /// is opened from the backup ([`Self::source`] is
    /// [`LoadSource::Backup`]) and is read-only until restored. Also removes
    /// temp files left by an interrupted save (best effort; they hold
    /// encrypted data only).
    pub fn open(path: impl Into<PathBuf>, passphrase: &[u8]) -> Result<Self, PersistError> {
        let path = path.into();
        let passphrase = Zeroizing::new(passphrase.to_vec());
        let (loaded, image) = load_with_fallback_with_image(&path, &passphrase)?;
        let _ = cleanup_stale_temp_files(&path);
        Ok(VaultSession {
            path,
            passphrase,
            vault: loaded.vault,
            fingerprint: loaded.fingerprint,
            cover: image,
            source: loaded.source,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Which file the current state was loaded from.
    pub fn source(&self) -> LoadSource {
        self.source
    }

    /// True while opened from the backup (read-only).
    pub fn is_from_backup(&self) -> bool {
        self.source == LoadSource::Backup
    }

    /// The in-memory vault (may contain changes that are not saved yet).
    pub fn vault(&self) -> &Vault {
        &self.vault
    }

    /// Changes made here are in memory only until [`Self::save`] succeeds.
    pub fn vault_mut(&mut self) -> &mut Vault {
        &mut self.vault
    }

    /// Writes the in-memory vault through [`save_vault_file`] with the
    /// session fingerprint. On success the fingerprint is updated. On any
    /// error (e.g. [`PersistError::Conflict`] when another program or device
    /// saved since, or [`PersistError::Locked`]) nothing was written and the
    /// in-memory changes are kept, so the save can be retried or the changes
    /// discarded with [`Self::reload`]. Conflicts are never resolved by
    /// overwriting.
    pub fn save(&mut self) -> Result<Durability, SessionError> {
        if self.is_from_backup() {
            return Err(SessionError::ReadOnlyBackup);
        }
        let report = save_vault_file(
            &self.path,
            &self.cover,
            &self.vault,
            &self.passphrase,
            &self.fingerprint,
        )?;
        self.fingerprint = report.fingerprint;
        Ok(report.durability)
    }

    /// Discards in-memory changes and reloads from disk (falling back to the
    /// backup as [`Self::open`] does). On error the session is unchanged.
    pub fn reload(&mut self) -> Result<LoadSource, PersistError> {
        let (loaded, image) = load_with_fallback_with_image(&self.path, &self.passphrase)?;
        self.vault = loaded.vault;
        self.fingerprint = loaded.fingerprint;
        self.cover = image;
        self.source = loaded.source;
        Ok(loaded.source)
    }

    /// Replaces an unreadable or missing primary image with the encrypted
    /// backup ([`restore_vault_from_backup`]: the unreadable primary is kept
    /// as a quarantine copy, never deleted). Fails with
    /// [`PersistError::PrimaryIsReadable`] if the primary still opens.
    /// Afterwards the session matches the restored primary and can save.
    pub fn restore_backup(&mut self) -> Result<(), PersistError> {
        let report = restore_vault_from_backup(&self.path, &self.passphrase)?;
        if report.fingerprint == self.fingerprint {
            // The session already holds exactly the restored image.
            self.source = LoadSource::Primary;
        } else {
            // The backup is not what this session loaded: re-read it.
            self.reload()?;
        }
        Ok(())
    }

    /// The saved vault image exactly as stored on disk, for export: read and
    /// returned unchanged (no decode, re-encode or re-embed), and only if it
    /// is the version this session last loaded or saved
    /// ([`PersistError::Conflict`] otherwise). In-memory changes that were
    /// not saved are not included. Refused while opened from the backup.
    pub fn export_image(&self) -> Result<Vec<u8>, SessionError> {
        if self.is_from_backup() {
            return Err(SessionError::ReadOnlyBackup);
        }
        Ok(read_saved_image(&self.path, &self.fingerprint)?)
    }

    /// Writes [`Self::export_image`] (the saved file, byte-for-byte) to
    /// `dest`. Refuses the vault file itself and its backup and lock files,
    /// and an existing `dest` unless `replace_existing`. The bytes go to a
    /// temp file in the destination folder, are flushed, then renamed into
    /// place, so a failed export never leaves a partial file under `dest`.
    pub fn export_to_file(&self, dest: &Path, replace_existing: bool) -> Result<(), SessionError> {
        if is_vault_side_path(&self.path, dest) {
            return Err(SessionError::ExportOntoVault);
        }
        if !replace_existing && fs::symlink_metadata(dest).is_ok() {
            return Err(SessionError::ExportExists);
        }
        let bytes = self.export_image()?;
        write_via_temp(dest, &bytes).map_err(SessionError::ExportIo)
    }
}

/// `path` with its folder resolved (the file itself may not exist yet).
fn resolve(path: &Path) -> PathBuf {
    if let Ok(p) = path.canonicalize() {
        return p;
    }
    match (path.parent(), path.file_name()) {
        (Some(dir), Some(name)) if !dir.as_os_str().is_empty() => dir
            .canonicalize()
            .map(|d| d.join(name))
            .unwrap_or_else(|_| path.to_path_buf()),
        (_, Some(name)) => std::env::current_dir()
            .map(|d| d.join(name))
            .unwrap_or_else(|_| path.to_path_buf()),
        _ => path.to_path_buf(),
    }
}

/// True if `dest` is the vault file at `vault`, its backup or lock file.
fn is_vault_side_path(vault: &Path, dest: &Path) -> bool {
    let dest = resolve(dest);
    let mut protected = vec![vault.to_path_buf()];
    protected.extend(backup_path_for(vault).ok());
    protected.extend(lock_path_for(vault).ok());
    protected.iter().any(|p| resolve(p) == dest)
}

fn write_via_temp(dest: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = match dest.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let name = dest
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no file name"))?;
    let mut suffix = [0u8; 8];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut suffix);
    let suffix: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = dir.join(format!(".{}.export-{suffix}", name.to_string_lossy()));
    let result = (|| {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, dest)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
