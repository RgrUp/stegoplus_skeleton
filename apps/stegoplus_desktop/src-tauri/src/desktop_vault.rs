//! Desktop password vault (Phase 3F-2): the logic behind the Tauri vault
//! commands, free of Tauri types so it can be unit-tested.
//!
//! Everything security-relevant is in `stegoplus_core`: generators,
//! encryption, the `VLT1` format and the safe persistence API, through the
//! shared [`VaultSession`] (the same session type the iOS app uses through
//! its C interface). This module adds only desktop policy, mirroring iOS:
//!
//! * **Save first.** Every add, edit and delete is saved immediately. An
//!   item added, or given a new password, counts as *unsaved* until a save
//!   succeeds; its password cannot be copied until then, so a new password
//!   can't be used anywhere before it is stored.
//! * **Failed saves** keep the change in memory, marked unsaved, with retry
//!   and discard (reload). The file on disk keeps the previous version.
//! * **Conflicts** (another program or device saved the file since it was
//!   opened) are never overwritten: nothing is written, and the user can
//!   discard and reload.
//! * **Export** returns only the saved file, byte-for-byte, and is refused
//!   while anything is unsaved or the vault is open from its backup.
//! * Nothing here writes plaintext to disk or logs field values.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use serde::Serialize;
use stegoplus_core::vault::{CredentialSummary, MAX_VAULT_IMAGE_BYTES};
use stegoplus_core::{CredentialUpdate, PersistError, SessionError, VaultSession};

/// New vaults need room for a few hundred items (the same minimum as iOS:
/// about a 512 × 512 picture), because a vault's picture can't be changed.
pub const MIN_COVER_CAPACITY_BYTES: u64 = 60_000;

const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// The unlocked vault plus the desktop's saved/unsaved bookkeeping.
pub struct ActiveVault {
    session: VaultSession,
    /// Items added, or given a new password, since the last successful save.
    unsaved: HashSet<u64>,
    /// The last save failed: memory differs from the file.
    dirty: bool,
}

/// Shown to the user about the open vault. Contains no secrets.
#[derive(Debug, Serialize, PartialEq)]
pub struct VaultStatus {
    pub file_name: String,
    pub path: String,
    pub from_backup: bool,
    pub unsaved_changes: bool,
    pub count: usize,
    /// Why export is unavailable right now (`None` = available).
    pub export_blocked: Option<String>,
}

/// One list row. Ids are strings: they are random 64-bit values, beyond
/// JavaScript's exact integer range.
#[derive(Debug, Serialize, PartialEq)]
pub struct SummaryRow {
    pub id: String,
    pub service: String,
    pub username: String,
    pub url: String,
    pub updated_at: i64,
    /// Added or given a new password, and not saved yet.
    pub unsaved: bool,
}

/// Result of a change: whether it was applied in memory, and whether it is
/// saved. `message` is for the user and never contains field values.
#[derive(Debug, Serialize, PartialEq)]
pub struct ChangeOutcome {
    pub applied: bool,
    pub saved: bool,
    /// The save failed because the file changed elsewhere: offer discard.
    pub conflict: bool,
    pub message: String,
    pub id: Option<String>,
}

/// Fields from the editor. Holds secrets; dropped right after use.
#[derive(Debug, Default, serde::Deserialize)]
pub struct CredentialFields {
    pub service: String,
    pub username: String,
    /// Empty when editing means "keep the current password".
    pub password: String,
    pub url: String,
    pub notes: String,
}

impl Drop for CredentialFields {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.password.zeroize();
        self.notes.zeroize();
    }
}

/// Which secret field to reveal or copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretField {
    Password,
    Notes,
}

/// Parses an id string from the UI.
pub fn parse_id(id: &str) -> Result<u64, String> {
    id.parse::<u64>().map_err(|_| "Unknown item.".to_string())
}

/// User-facing text for a persistence error. Never contains field values.
pub fn persist_message(e: &PersistError) -> String {
    match e {
        PersistError::Conflict => "The vault file was changed by another program or device after you opened it, \
             so nothing was written. Discard your change and reload to see the newer version."
            .into(),
        PersistError::Locked => {
            "Another save of this vault is in progress (another StegoPlus window or app). Try again in a moment.".into()
        }
        PersistError::Open(_) | PersistError::ExistingVaultUnreadable(_) => {
            "Could not unlock. The passphrase may be wrong, or the file is not a vault or has been damaged.".into()
        }
        PersistError::NotFound => "The vault file was not found.".into(),
        PersistError::AlreadyExists => "A file already exists at that location. Choose a new file name.".into(),
        PersistError::BackupMissing => "There is no backup of this vault to restore.".into(),
        PersistError::PrimaryIsReadable => "The current vault file still opens, so there is nothing to restore.".into(),
        PersistError::FileTooLarge { .. } => "The file is too large to be a vault photo.".into(),
        PersistError::SymlinkRefused => "Symbolic links are not accepted for vault files.".into(),
        PersistError::Embed(_) => {
            "This picture cannot hold the vault (it may be too large, over 4096 px, or too small). Choose another PNG.".into()
        }
        PersistError::EmptyPassphrase => "The master passphrase must not be empty.".into(),
        other => format!("The vault file could not be read or written ({other})."),
    }
}

pub fn session_message(e: &SessionError) -> String {
    match e {
        SessionError::ReadOnlyBackup => {
            "This vault is open from its backup and is read-only. Restore this version first."
                .into()
        }
        SessionError::ExportOntoVault => {
            "Choose a different file: export can't replace the open vault or its backup.".into()
        }
        SessionError::ExportExists => "A file already exists there. Choose a new file name.".into(),
        SessionError::ExportIo(e) => format!("The export could not be written ({e})."),
        SessionError::Persist(p) => persist_message(p),
    }
}

fn row(s: &CredentialSummary, unsaved: &HashSet<u64>) -> SummaryRow {
    SummaryRow {
        id: s.id.to_string(),
        service: s.service.clone(),
        username: s.username.clone(),
        url: s.url.clone().unwrap_or_default(),
        updated_at: s.updated_at,
        unsaved: unsaved.contains(&s.id),
    }
}

fn optional(s: &str) -> Option<String> {
    let t = s.trim();
    (!t.is_empty()).then(|| t.to_owned())
}

/// Reads and checks a cover picture for a new vault: a PNG file within the
/// size limit and with enough capacity. Returns its exact bytes.
pub fn read_cover(cover_path: &Path) -> Result<Vec<u8>, String> {
    let meta =
        fs::metadata(cover_path).map_err(|_| "The picture could not be read.".to_string())?;
    if meta.len() > MAX_VAULT_IMAGE_BYTES {
        return Err("The picture is too large.".into());
    }
    let bytes = fs::read(cover_path).map_err(|_| "The picture could not be read.".to_string())?;
    if !bytes.starts_with(&PNG_SIGNATURE) {
        return Err(
            "Choose a PNG picture for the vault (convert other formats to PNG first).".into(),
        );
    }
    let analysis = stegoplus_core::stego::analyze_cover(cover_path)
        .map_err(|_| "The picture could not be read as an image.".to_string())?;
    // Same formula as iOS: 2 bits per pixel, minus the stream overhead.
    let capacity = (analysis.pixels / 4).saturating_sub(58);
    if capacity < MIN_COVER_CAPACITY_BYTES {
        return Err("This picture is too small to hold a vault. Choose one at least about 512 × 512 pixels.".into());
    }
    Ok(bytes)
}

impl ActiveVault {
    pub fn create(cover_path: &Path, vault_path: &Path, passphrase: &str) -> Result<Self, String> {
        if passphrase.is_empty() {
            return Err("Enter or generate a master passphrase.".into());
        }
        let cover = read_cover(cover_path)?;
        let session = VaultSession::create(vault_path, &cover, passphrase.as_bytes())
            .map_err(|e| persist_message(&e))?;
        Ok(ActiveVault {
            session,
            unsaved: HashSet::new(),
            dirty: false,
        })
    }

    pub fn open(vault_path: &Path, passphrase: &str) -> Result<Self, String> {
        if passphrase.is_empty() {
            return Err("Enter the master passphrase.".into());
        }
        let session = VaultSession::open(vault_path, passphrase.as_bytes())
            .map_err(|e| persist_message(&e))?;
        Ok(ActiveVault {
            session,
            unsaved: HashSet::new(),
            dirty: false,
        })
    }

    fn has_unsaved(&self) -> bool {
        self.dirty || !self.unsaved.is_empty()
    }

    pub fn export_blocked(&self) -> Option<String> {
        if self.session.is_from_backup() {
            Some("Restore this version first: the latest vault file could not be read.".into())
        } else if self.has_unsaved() {
            Some(
                "Save or discard your unsaved change first. Export copies only what is saved."
                    .into(),
            )
        } else {
            None
        }
    }

    pub fn status(&self) -> VaultStatus {
        let path = self.session.path();
        VaultStatus {
            file_name: path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
            path: path.display().to_string(),
            from_backup: self.session.is_from_backup(),
            unsaved_changes: self.has_unsaved(),
            count: self.session.vault().len(),
            export_blocked: self.export_blocked(),
        }
    }

    /// Summaries only (never passwords or notes), sorted by service.
    pub fn list(&self, query: &str) -> Vec<SummaryRow> {
        let q = query.trim();
        let vault = self.session.vault();
        let mut rows: Vec<SummaryRow> = if q.is_empty() {
            vault.list()
        } else {
            vault.search(q)
        }
        .iter()
        .map(|s| row(s, &self.unsaved))
        .collect();
        rows.sort_by(|a, b| {
            a.service
                .to_lowercase()
                .cmp(&b.service.to_lowercase())
                .then_with(|| a.username.cmp(&b.username))
        });
        rows
    }

    /// One secret, on explicit user action only.
    pub fn secret(&self, id: u64, field: SecretField) -> Result<String, String> {
        let cred = self
            .session
            .vault()
            .get(id)
            .map_err(|_| "Unknown item.".to_string())?;
        Ok(match field {
            SecretField::Password => cred.password().to_owned(),
            SecretField::Notes => cred.notes().unwrap_or("").to_owned(),
        })
    }

    /// The password for copying: refused until the item is saved.
    pub fn password_for_copy(&self, id: u64) -> Result<String, String> {
        if self.unsaved.contains(&id) {
            return Err(
                "This password is not saved yet. Save it successfully before using or copying it."
                    .into(),
            );
        }
        self.secret(id, SecretField::Password)
    }

    fn save_after_change(&mut self, saved_message: &str, id: Option<u64>) -> ChangeOutcome {
        match self.session.save() {
            Ok(_) => {
                self.unsaved.clear();
                self.dirty = false;
                ChangeOutcome {
                    applied: true,
                    saved: true,
                    conflict: false,
                    message: saved_message.into(),
                    id: id.map(|i| i.to_string()),
                }
            }
            Err(e) => {
                self.dirty = true;
                let conflict = matches!(e, SessionError::Persist(PersistError::Conflict));
                ChangeOutcome {
                    applied: true,
                    saved: false,
                    conflict,
                    message: format!("Not saved. {}", session_message(&e)),
                    id: id.map(|i| i.to_string()),
                }
            }
        }
    }

    fn refuse_edit(&self) -> Option<ChangeOutcome> {
        self.session.is_from_backup().then(|| ChangeOutcome {
            applied: false,
            saved: false,
            conflict: false,
            message:
                "This vault is open from its backup and is read-only. Restore this version first."
                    .into(),
            id: None,
        })
    }

    fn rejected(message: impl Into<String>) -> ChangeOutcome {
        ChangeOutcome {
            applied: false,
            saved: false,
            conflict: false,
            message: message.into(),
            id: None,
        }
    }

    pub fn add(&mut self, f: &CredentialFields) -> ChangeOutcome {
        if let Some(r) = self.refuse_edit() {
            return r;
        }
        let service = f.service.trim();
        if service.is_empty() {
            return Self::rejected("A service name is required.");
        }
        if f.password.is_empty() {
            return Self::rejected("Generate or enter a password.");
        }
        let id = match self.session.vault_mut().add_credential(
            service,
            f.username.trim(),
            f.password.as_str(),
            optional(&f.url),
            (!f.notes.is_empty()).then(|| f.notes.clone()),
        ) {
            Ok(id) => id,
            Err(_) => {
                return Self::rejected(
                    "These values are not allowed (each field is limited to 8 KB).",
                )
            }
        };
        self.unsaved.insert(id);
        self.save_after_change("Saved. Its password can now be copied.", Some(id))
    }

    /// Applies only the fields that changed. An empty password keeps the
    /// current one.
    pub fn update(&mut self, id: u64, f: &CredentialFields) -> ChangeOutcome {
        if let Some(r) = self.refuse_edit() {
            return r;
        }
        let Ok(current) = self.session.vault().get(id) else {
            return Self::rejected("Unknown item.");
        };
        let service = f.service.trim();
        if service.is_empty() {
            return Self::rejected("A service name is required.");
        }
        let mut update = CredentialUpdate::new();
        let mut changed = false;
        if service != current.service() {
            update = update.service(service);
            changed = true;
        }
        if f.username.trim() != current.username() {
            update = update.username(f.username.trim());
            changed = true;
        }
        let url = optional(&f.url);
        if url.as_deref() != current.url() {
            update = update.url(url);
            changed = true;
        }
        let notes = (!f.notes.is_empty()).then(|| f.notes.clone());
        if notes.as_deref() != current.notes() {
            update = update.notes(notes);
            changed = true;
        }
        let new_password = !f.password.is_empty();
        if new_password {
            update = update.password(f.password.as_str());
            changed = true;
        }
        if !changed {
            return ChangeOutcome {
                applied: true,
                saved: !self.has_unsaved(),
                conflict: false,
                message: "No changes.".into(),
                id: Some(id.to_string()),
            };
        }
        if self
            .session
            .vault_mut()
            .update_credential(id, update)
            .is_err()
        {
            return Self::rejected("These values are not allowed (each field is limited to 8 KB).");
        }
        if new_password {
            self.unsaved.insert(id);
        }
        self.save_after_change("Changes saved.", Some(id))
    }

    pub fn delete(&mut self, id: u64) -> ChangeOutcome {
        if let Some(r) = self.refuse_edit() {
            return r;
        }
        if self.session.vault_mut().delete_credential(id).is_err() {
            return Self::rejected("Unknown item.");
        }
        self.unsaved.remove(&id);
        self.save_after_change("Item deleted.", None)
    }

    pub fn retry_save(&mut self) -> ChangeOutcome {
        if let Some(r) = self.refuse_edit() {
            return r;
        }
        self.save_after_change("Saved.", None)
    }

    /// Drops unsaved changes and reloads the file.
    pub fn discard_changes(&mut self) -> Result<(), String> {
        self.session.reload().map_err(|e| persist_message(&e))?;
        self.unsaved.clear();
        self.dirty = false;
        Ok(())
    }

    /// Makes the backup the current vault file again (the unreadable file
    /// is kept as a quarantine copy, never deleted).
    pub fn restore_backup(&mut self) -> Result<(), String> {
        self.session
            .restore_backup()
            .map_err(|e| persist_message(&e))?;
        self.unsaved.clear();
        self.dirty = false;
        Ok(())
    }

    /// Writes the saved vault image, byte-for-byte, to `dest` (core
    /// [`VaultSession::export_to_file`]: temp file + rename, never onto the
    /// vault or its backup). Refused while anything is unsaved or the vault
    /// is open from its backup. Replacing an existing file is allowed: the
    /// system save dialog has already asked about it.
    pub fn export_to(&self, dest: &Path) -> Result<String, String> {
        if let Some(reason) = self.export_blocked() {
            return Err(reason);
        }
        self.session
            .export_to_file(dest, true)
            .map_err(|e| session_message(&e))?;
        Ok(format!(
            "Exported {}. This is a separate copy: changes made later to either copy are not added to the other.",
            dest.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
        ))
    }
}

#[cfg(test)]
#[path = "desktop_vault_tests.rs"]
mod tests;
