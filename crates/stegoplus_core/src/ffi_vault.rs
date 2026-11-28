//! C-compatible FFI for the credential vault and generators (Phase 3D-1).
//!
//! A thin adapter over [`crate::generators`], [`crate::vault::Vault`] and
//! the Phase 3C persistence layer ([`crate::vault::create_vault_file`],
//! [`crate::vault::save_vault_file`], ...). It contains no cryptography,
//! no password generation, and no file-writing logic of its own: every
//! write goes through the persistence functions, so their fingerprint
//! (stale-write) checks, exclusive lock, verified atomic replace and
//! encrypted `.bak` backup all apply unchanged.
//!
//! The general conventions of [`crate::ffi`] apply here too (borrowed
//! `(pointer, length)` inputs, `stgplus_free` for every returned buffer,
//! `catch_unwind` at every exported function). This module adds:
//!
//! # Sessions and handles
//!
//! An unlocked vault lives in a Rust-side *session*, identified by an
//! opaque, non-zero `uint64_t` handle:
//!
//! * `stgplus_vault_create` / `stgplus_vault_open` return a new handle.
//! * `stgplus_vault_close` *locks* the vault: it removes the session and
//!   drops it, which zeroizes the retained master passphrase and every
//!   credential's password and notes (see "Memory" below).
//! * Handles are never reused (a 64-bit counter), and every call looks the
//!   handle up in a registry first. A handle that is `0`, was never
//!   issued, or was already closed returns `STGPLUS_ERR_INVALID_HANDLE`.
//!   Using a handle after `stgplus_vault_close` is therefore a defined
//!   error, not undefined behaviour.
//! * Calls on one session are serialized by a per-session mutex; calls on
//!   different sessions may run concurrently. `stgplus_vault_close` does
//!   not wait for a call already in progress on another thread; that call
//!   finishes on the detached session, which is then dropped (and wiped).
//!
//! A session holds:
//! * the vault file path;
//! * the master passphrase, in a zeroizing buffer. It is needed to save
//!   (the format derives a fresh scrypt key per encryption, so no derived
//!   key can be cached without changing the crypto), to reload, and to
//!   restore. Keeping it here means the Swift side can discard its own copy
//!   right after unlocking. It is wiped on close;
//! * the decrypted [`Vault`];
//! * the [`VaultFingerprint`] of the image it was loaded from or last
//!   saved as, passed to every save;
//! * the cover PNG used for saves: for a vault created in this session, the
//!   clean cover the caller supplied; otherwise the encrypted image that
//!   was opened. Embedding writes fixed LSB positions, so re-embedding into
//!   the previous vault image only overwrites them. Bits beyond the new
//!   payload keep earlier ciphertext, whose salt and nonce were
//!   overwritten. The clean cover is never stored on disk: a clean copy
//!   next to the vault image would make the embedding trivial to detect.
//! * whether it was loaded from the backup.
//!
//! # Saving and conflicts
//!
//! Add, update and delete change only the in-memory vault.
//! `stgplus_vault_save` writes it with `save_vault_file`, passing the
//! session fingerprint. On `STGPLUS_ERR_CONFLICT` (someone else saved or
//! restored since) or `STGPLUS_ERR_LOCKED` (another writer holds the
//! lock), nothing is written and the in-memory changes are kept, so the
//! caller may retry the save, or discard them with `stgplus_vault_reload`.
//! Conflicts are never resolved by overwriting.
//!
//! A session opened from the backup (`out_from_backup == 1`) is read-only:
//! save returns `STGPLUS_ERR_REFUSED` until `stgplus_vault_restore_backup`
//! has made the backup the primary again.
//!
//! # Memory
//!
//! Passwords and notes are held in zeroizing buffers inside the vault,
//! secret inputs are UTF-8-validated in place (nothing is copied on
//! failure), and every returned buffer is zeroed by `stgplus_free`. The
//! limits listed in [`crate::vault`] apply: service, username and URL are
//! plain strings, and copies inside dependencies or made by the caller are
//! not covered.
//!
//! No function logs. Return codes and error paths carry no field content.

use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use zeroize::Zeroizing;

use crate::ffi::{
    borrow_input, init_outputs, publish_output, STGPLUS_ERR_INVALID_ARG, STGPLUS_ERR_NULL_ARG,
    STGPLUS_ERR_OPERATION, STGPLUS_ERR_PANIC, STGPLUS_OK,
};
use crate::generators::{generate_passphrase_default, generate_password_default};
use crate::vault::{
    cleanup_stale_temp_files, create_vault_file, load_with_fallback_with_image, read_saved_image,
    restore_vault_from_backup, save_vault_file, CredentialSummary, CredentialUpdate, Durability, LoadSource,
    PersistError, Vault, VaultError, VaultFingerprint, VaultImageError, MAX_ENTRIES, MAX_FIELD_LEN,
};

/* ---------------- return codes (in addition to crate::ffi's) ---------------- */

/// The handle is 0, was never issued, or has been closed.
pub const STGPLUS_ERR_INVALID_HANDLE: i32 = -5;
/// The vault file changed since this session loaded or last saved it.
pub const STGPLUS_ERR_CONFLICT: i32 = -6;
/// Another writer holds the vault lock. Nothing was changed.
pub const STGPLUS_ERR_LOCKED: i32 = -7;
/// No such credential id, vault file, or backup.
pub const STGPLUS_ERR_NOT_FOUND: i32 = -8;
/// `stgplus_vault_create`: a file already exists at the path.
pub const STGPLUS_ERR_ALREADY_EXISTS: i32 = -9;
/// Filesystem error (permissions, symlinked path, failed verification...).
pub const STGPLUS_ERR_IO: i32 = -10;
/// The cover or vault image is unusable: not a PNG, over the size limits,
/// or too small to hold the vault.
pub const STGPLUS_ERR_IMAGE: i32 = -11;
/// The operation is not allowed in the current state (saving a session
/// opened from the backup; restoring while the primary still opens).
pub const STGPLUS_ERR_REFUSED: i32 = -12;

/* ---------------- field selectors ---------------- */

pub const STGPLUS_FIELD_SERVICE: u32 = 1 << 0;
pub const STGPLUS_FIELD_USERNAME: u32 = 1 << 1;
pub const STGPLUS_FIELD_PASSWORD: u32 = 1 << 2;
pub const STGPLUS_FIELD_URL: u32 = 1 << 3;
pub const STGPLUS_FIELD_NOTES: u32 = 1 << 4;
const ALL_FIELDS: u32 =
    STGPLUS_FIELD_SERVICE | STGPLUS_FIELD_USERNAME | STGPLUS_FIELD_PASSWORD | STGPLUS_FIELD_URL | STGPLUS_FIELD_NOTES;

/* ---------------- C types ---------------- */

/// A borrowed, length-delimited byte buffer. `(NULL, 0)` is empty.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct StgplusBuf {
    pub ptr: *const u8,
    pub len: usize,
}

/// Credential text fields, each UTF-8 and at most `MAX_FIELD_LEN` bytes.
/// An empty `url` or `notes` means "none".
#[repr(C)]
pub struct StgplusCredentialFields {
    pub service: StgplusBuf,
    pub username: StgplusBuf,
    pub password: StgplusBuf,
    pub url: StgplusBuf,
    pub notes: StgplusBuf,
}

/* ---------------- session registry ---------------- */

struct Session {
    path: PathBuf,
    passphrase: Zeroizing<Vec<u8>>,
    vault: Vault,
    fingerprint: VaultFingerprint,
    cover: Vec<u8>,
    source: LoadSource,
}

type Shared = Arc<Mutex<Session>>;

static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);

fn registry() -> &'static Mutex<HashMap<u64, Shared>> {
    static REGISTRY: OnceLock<Mutex<HashMap<u64, Shared>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Registry operations are single map calls that cannot leave the map
/// inconsistent, so a poisoned registry lock is safe to keep using.
fn registry_lock() -> std::sync::MutexGuard<'static, HashMap<u64, Shared>> {
    registry().lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn register(session: Session) -> u64 {
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    registry_lock().insert(handle, Arc::new(Mutex::new(session)));
    handle
}

/// Runs `f` on the session behind `handle`, holding its mutex. A session
/// whose mutex was poisoned by an earlier panic reports
/// `STGPLUS_ERR_PANIC`; it can still be closed.
fn with_session<T>(handle: u64, f: impl FnOnce(&mut Session) -> Result<T, i32>) -> Result<T, i32> {
    let shared = registry_lock().get(&handle).cloned().ok_or(STGPLUS_ERR_INVALID_HANDLE)?;
    let mut session = shared.lock().map_err(|_| STGPLUS_ERR_PANIC)?;
    f(&mut session)
}

/* ---------------- helpers ---------------- */

/// Runs `f` with panics contained. `reset` restores the documented failure
/// state of every output slot if `f` panics.
fn contain(reset: impl FnOnce(), f: impl FnOnce() -> Result<(), i32>) -> i32 {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => STGPLUS_OK,
        Ok(Err(code)) => code,
        Err(_) => {
            reset();
            STGPLUS_ERR_PANIC
        }
    }
}

/// # Safety
/// A non-NULL `p` must be valid for writes.
unsafe fn reset_slot<T>(p: *mut T, value: T) {
    if !p.is_null() {
        p.write(value);
    }
}

fn persist_code(e: &PersistError) -> i32 {
    match e {
        PersistError::EmptyPassphrase => STGPLUS_ERR_INVALID_ARG,
        PersistError::InvalidPath
        | PersistError::SymlinkRefused
        | PersistError::VerificationFailed
        | PersistError::Io { .. } => STGPLUS_ERR_IO,
        PersistError::AlreadyExists => STGPLUS_ERR_ALREADY_EXISTS,
        PersistError::NotFound | PersistError::BackupMissing => STGPLUS_ERR_NOT_FOUND,
        PersistError::FileTooLarge { .. } => STGPLUS_ERR_IMAGE,
        PersistError::Locked => STGPLUS_ERR_LOCKED,
        PersistError::Conflict => STGPLUS_ERR_CONFLICT,
        PersistError::Embed(VaultImageError::Serialize(_)) => STGPLUS_ERR_INVALID_ARG,
        PersistError::Embed(VaultImageError::EmptyPassphrase) => STGPLUS_ERR_INVALID_ARG,
        PersistError::Embed(_) => STGPLUS_ERR_IMAGE,
        PersistError::Open(VaultImageError::ImageTooLarge { .. })
        | PersistError::ExistingVaultUnreadable(VaultImageError::ImageTooLarge { .. }) => STGPLUS_ERR_IMAGE,
        // Wrong passphrase, corrupted image, or not a vault: deliberately
        // not distinguished.
        PersistError::Open(_) | PersistError::ExistingVaultUnreadable(_) => STGPLUS_ERR_OPERATION,
        PersistError::PrimaryIsReadable => STGPLUS_ERR_REFUSED,
    }
}

fn vault_code(e: &VaultError) -> i32 {
    match e {
        VaultError::NotFound(_) => STGPLUS_ERR_NOT_FOUND,
        _ => STGPLUS_ERR_INVALID_ARG,
    }
}

/// Borrows a required, non-empty input (path, cover, passphrase).
///
/// # Safety
/// A non-NULL `p` must be readable for `len` bytes during the call.
unsafe fn required<'a>(p: *const u8, len: usize) -> Result<&'a [u8], i32> {
    borrow_input(p, len, false, false)
}

/// Converts path bytes to a path. Interior NUL bytes are rejected.
fn path_from_bytes(bytes: &[u8]) -> Result<PathBuf, i32> {
    if bytes.contains(&0) {
        return Err(STGPLUS_ERR_INVALID_ARG);
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Ok(PathBuf::from(std::ffi::OsStr::from_bytes(bytes)))
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(bytes).map(PathBuf::from).map_err(|_| STGPLUS_ERR_INVALID_ARG)
    }
}

/// Borrows a text field and validates it in place (UTF-8, length limit),
/// without copying anything.
///
/// # Safety
/// A non-NULL `buf.ptr` must be readable for `buf.len` bytes during the call.
unsafe fn borrow_text<'a>(buf: StgplusBuf) -> Result<&'a str, i32> {
    let bytes = borrow_input(buf.ptr, buf.len, true, true)?;
    if bytes.len() > MAX_FIELD_LEN {
        return Err(STGPLUS_ERR_INVALID_ARG);
    }
    std::str::from_utf8(bytes).map_err(|_| STGPLUS_ERR_INVALID_ARG)
}

fn optional(s: &str) -> Option<String> {
    (!s.is_empty()).then(|| s.to_owned())
}

/// Serializes summaries for `stgplus_vault_list` (all little-endian):
/// `u32 count`, then per entry `u64 id`, `i64 updated_at`, and service,
/// username, url, each as `u32 byte length` + UTF-8 bytes (url length 0
/// when absent). Contains no password or notes.
fn encode_summaries(list: &[CredentialSummary]) -> Vec<u8> {
    let text_len =
        |s: &CredentialSummary| s.service.len() + s.username.len() + s.url.as_deref().map_or(0, str::len);
    let size = 4 + list.iter().map(|s| 8 + 8 + 3 * 4 + text_len(s)).sum::<usize>();
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(&(list.len() as u32).to_le_bytes());
    for s in list {
        out.extend_from_slice(&s.id.to_le_bytes());
        out.extend_from_slice(&s.updated_at.to_le_bytes());
        for field in [s.service.as_str(), s.username.as_str(), s.url.as_deref().unwrap_or("")] {
            out.extend_from_slice(&(field.len() as u32).to_le_bytes());
            out.extend_from_slice(field.as_bytes());
        }
    }
    out
}

/// Common body of create/open: validate the inputs, run `make`, register
/// the session, and write the handle.
///
/// # Safety
/// See the caller contract in the header.
unsafe fn open_session(
    path_ptr: *const u8,
    path_len: usize,
    pass_ptr: *const u8,
    pass_len: usize,
    out_handle: *mut u64,
    make: impl FnOnce(PathBuf, Zeroizing<Vec<u8>>) -> Result<Session, i32>,
) -> Result<(), i32> {
    if out_handle.is_null() {
        return Err(STGPLUS_ERR_NULL_ARG);
    }
    let path = path_from_bytes(required(path_ptr, path_len)?)?;
    let passphrase = Zeroizing::new(required(pass_ptr, pass_len)?.to_vec());
    let session = make(path, passphrase)?;
    out_handle.write(register(session));
    Ok(())
}

/* ---------------- generators ---------------- */

/// Generates a 28-character password (lowercase, uppercase, digits and
/// symbols) with the core generator. Output as for `stgplus_free`.
///
/// # Safety
/// See the caller contract in the header.
#[no_mangle]
pub unsafe extern "C" fn stgplus_generate_password(out_ptr: *mut *mut u8, out_len: *mut usize) -> i32 {
    generate(out_ptr, out_len, generate_password_default)
}

/// Generates a six-word diceware passphrase (EFF large wordlist, words
/// separated by single spaces) with the core generator.
///
/// # Safety
/// See the caller contract in the header.
#[no_mangle]
pub unsafe extern "C" fn stgplus_generate_passphrase(out_ptr: *mut *mut u8, out_len: *mut usize) -> i32 {
    generate(out_ptr, out_len, generate_passphrase_default)
}

unsafe fn generate(
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
    f: fn() -> Result<String, crate::generators::GeneratorError>,
) -> i32 {
    contain(
        || {
            init_outputs(out_ptr, out_len);
        },
        || {
            if !init_outputs(out_ptr, out_len) {
                return Err(STGPLUS_ERR_NULL_ARG);
            }
            // The default options are always valid; a failure would be a bug.
            let secret = f().map_err(|_| STGPLUS_ERR_OPERATION)?;
            publish_output(secret.into_bytes(), out_ptr, out_len);
            Ok(())
        },
    )
}

/* ---------------- session lifecycle ---------------- */

/// Creates a new, empty vault image at `path` from the PNG `cover`, sealed
/// with `pass`, and returns an unlocked session for it in `*out_handle`.
/// Never replaces an existing file (`STGPLUS_ERR_ALREADY_EXISTS`).
///
/// # Safety
/// See the caller contract in the header.
#[no_mangle]
pub unsafe extern "C" fn stgplus_vault_create(
    path_ptr: *const u8,
    path_len: usize,
    cover_ptr: *const u8,
    cover_len: usize,
    pass_ptr: *const u8,
    pass_len: usize,
    out_handle: *mut u64,
) -> i32 {
    reset_slot(out_handle, 0);
    contain(
        || reset_slot(out_handle, 0),
        || {
            open_session(path_ptr, path_len, pass_ptr, pass_len, out_handle, |path, passphrase| {
                let cover = required(cover_ptr, cover_len)?;
                let vault = Vault::new();
                let report = create_vault_file(&path, cover, &vault, &passphrase).map_err(|e| persist_code(&e))?;
                Ok(Session {
                    path,
                    passphrase,
                    vault,
                    fingerprint: report.fingerprint,
                    cover: cover.to_vec(),
                    source: LoadSource::Primary,
                })
            })
        },
    )
}

/// Opens and decrypts the vault image at `path` with `pass`. If the primary
/// image is missing or does not open but the encrypted backup does, the
/// session is opened from the backup and `*out_from_backup` is set to 1
/// (otherwise 0). `out_from_backup` may be NULL.
///
/// Also removes temp files left by an interrupted save (best effort; they
/// hold encrypted data only).
///
/// # Safety
/// See the caller contract in the header.
#[no_mangle]
pub unsafe extern "C" fn stgplus_vault_open(
    path_ptr: *const u8,
    path_len: usize,
    pass_ptr: *const u8,
    pass_len: usize,
    out_handle: *mut u64,
    out_from_backup: *mut i32,
) -> i32 {
    reset_slot(out_handle, 0);
    reset_slot(out_from_backup, 0);
    contain(
        || {
            reset_slot(out_handle, 0);
            reset_slot(out_from_backup, 0);
        },
        || {
            let mut source = LoadSource::Primary;
            open_session(path_ptr, path_len, pass_ptr, pass_len, out_handle, |path, passphrase| {
                let (loaded, image) =
                    load_with_fallback_with_image(&path, &passphrase).map_err(|e| persist_code(&e))?;
                let _ = cleanup_stale_temp_files(&path);
                source = loaded.source;
                Ok(Session {
                    path,
                    passphrase,
                    vault: loaded.vault,
                    fingerprint: loaded.fingerprint,
                    cover: image,
                    source: loaded.source,
                })
            })?;
            reset_slot(out_from_backup, (source == LoadSource::Backup) as i32);
            Ok(())
        },
    )
}

/// Locks the vault: ends the session and wipes its passphrase and
/// credentials. Unsaved changes are discarded. The handle becomes invalid.
///
#[no_mangle]
pub extern "C" fn stgplus_vault_close(handle: u64) -> i32 {
    contain(
        || {},
        || {
            let removed = registry_lock().remove(&handle);
            // Dropping the last reference drops (and wipes) the session.
            removed.map(drop).ok_or(STGPLUS_ERR_INVALID_HANDLE)
        },
    )
}

/// Writes the in-memory vault to disk through `save_vault_file`, using the
/// session's fingerprint (stale-write protection), lock, verified atomic
/// replace, and encrypted backup. On success the session's fingerprint is
/// updated. `*out_synced` (may be NULL) is 1 if every directory sync
/// succeeded, 0 if the save is complete but may not survive power loss.
///
/// # Safety
/// See the caller contract in the header.
#[no_mangle]
pub unsafe extern "C" fn stgplus_vault_save(handle: u64, out_synced: *mut i32) -> i32 {
    reset_slot(out_synced, 0);
    contain(
        || reset_slot(out_synced, 0),
        || {
            let durability = with_session(handle, |s| {
                if s.source == LoadSource::Backup {
                    return Err(STGPLUS_ERR_REFUSED);
                }
                let report = save_vault_file(&s.path, &s.cover, &s.vault, &s.passphrase, &s.fingerprint)
                    .map_err(|e| persist_code(&e))?;
                s.fingerprint = report.fingerprint;
                Ok(report.durability)
            })?;
            reset_slot(out_synced, (durability == Durability::Synced) as i32);
            Ok(())
        },
    )
}

/// Discards in-memory changes and reloads the vault from disk with the
/// session's passphrase (falling back to the backup like
/// `stgplus_vault_open`; `out_from_backup` may be NULL). On failure the
/// session is left unchanged.
///
/// # Safety
/// See the caller contract in the header.
#[no_mangle]
pub unsafe extern "C" fn stgplus_vault_reload(handle: u64, out_from_backup: *mut i32) -> i32 {
    reset_slot(out_from_backup, 0);
    contain(
        || reset_slot(out_from_backup, 0),
        || {
            let source = with_session(handle, reload)?;
            reset_slot(out_from_backup, (source == LoadSource::Backup) as i32);
            Ok(())
        },
    )
}

fn reload(s: &mut Session) -> Result<LoadSource, i32> {
    let (loaded, image) = load_with_fallback_with_image(&s.path, &s.passphrase).map_err(|e| persist_code(&e))?;
    s.vault = loaded.vault;
    s.fingerprint = loaded.fingerprint;
    s.cover = image;
    s.source = loaded.source;
    Ok(loaded.source)
}

/// Replaces an unreadable or missing primary image with the encrypted
/// backup (`restore_vault_from_backup`: the unreadable primary is kept as a
/// quarantine copy, never deleted). Refused with `STGPLUS_ERR_REFUSED` if
/// the primary still opens. Afterwards the session matches the restored
/// primary and can be saved.
#[no_mangle]
pub extern "C" fn stgplus_vault_restore_backup(handle: u64) -> i32 {
    contain(
        || {},
        || {
            with_session(handle, |s| {
                let report = restore_vault_from_backup(&s.path, &s.passphrase).map_err(|e| persist_code(&e))?;
                let _ = report.durability;
                if report.fingerprint == s.fingerprint {
                    // The session already holds exactly the restored image.
                    s.source = LoadSource::Primary;
                } else {
                    // The backup is not what this session loaded: re-read it.
                    reload(s)?;
                }
                Ok(())
            })
        },
    )
}

/// Returns the saved vault image exactly as stored on disk, for export: the
/// bytes are read and handed back unchanged (no decoding, re-encoding or
/// re-embedding). They are returned only if they are the version this
/// session last loaded or saved (same fingerprint); otherwise
/// `STGPLUS_ERR_CONFLICT`. In-memory changes that were not saved are not in
/// the result. Refused with `STGPLUS_ERR_REFUSED` while the session was
/// opened from the backup (the primary on disk is the unreadable version),
/// until `stgplus_vault_restore_backup` succeeds. Free with `stgplus_free`.
///
/// # Safety
/// See the caller contract in the header.
#[no_mangle]
pub unsafe extern "C" fn stgplus_vault_export_image(handle: u64, out_ptr: *mut *mut u8, out_len: *mut usize) -> i32 {
    contain(
        || {
            init_outputs(out_ptr, out_len);
        },
        || {
            if !init_outputs(out_ptr, out_len) {
                return Err(STGPLUS_ERR_NULL_ARG);
            }
            let image = with_session(handle, |s| {
                if s.source == LoadSource::Backup {
                    return Err(STGPLUS_ERR_REFUSED);
                }
                read_saved_image(&s.path, &s.fingerprint).map_err(|e| persist_code(&e))
            })?;
            publish_output(image, out_ptr, out_len);
            Ok(())
        },
    )
}

/* ---------------- credentials ---------------- */

/// Lists credential summaries (id, service, username, url, updated_at) in
/// the format documented in the header. Never includes passwords or notes.
/// A non-empty `query` filters by case-insensitive substring match on
/// service, username and url; `(NULL, 0)` lists everything.
///
/// # Safety
/// See the caller contract in the header.
#[no_mangle]
pub unsafe extern "C" fn stgplus_vault_list(
    handle: u64,
    query_ptr: *const u8,
    query_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    contain(
        || {
            init_outputs(out_ptr, out_len);
        },
        || {
            if !init_outputs(out_ptr, out_len) {
                return Err(STGPLUS_ERR_NULL_ARG);
            }
            let query = borrow_text(StgplusBuf { ptr: query_ptr, len: query_len })?;
            let encoded = with_session(handle, |s| {
                let list = if query.is_empty() { s.vault.list() } else { s.vault.search(query) };
                Ok(encode_summaries(&list))
            })?;
            publish_output(encoded, out_ptr, out_len);
            Ok(())
        },
    )
}

/// Returns one secret field of one credential: `field` must be exactly
/// `STGPLUS_FIELD_PASSWORD` or `STGPLUS_FIELD_NOTES`. Absent notes return
/// success with an empty output. Call only on explicit user action.
///
/// # Safety
/// See the caller contract in the header.
#[no_mangle]
pub unsafe extern "C" fn stgplus_vault_get_secret(
    handle: u64,
    id: u64,
    field: u32,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    contain(
        || {
            init_outputs(out_ptr, out_len);
        },
        || {
            if !init_outputs(out_ptr, out_len) {
                return Err(STGPLUS_ERR_NULL_ARG);
            }
            if field != STGPLUS_FIELD_PASSWORD && field != STGPLUS_FIELD_NOTES {
                return Err(STGPLUS_ERR_INVALID_ARG);
            }
            let secret = with_session(handle, |s| {
                let cred = s.vault.get(id).map_err(|e| vault_code(&e))?;
                let value = if field == STGPLUS_FIELD_PASSWORD { cred.password() } else { cred.notes().unwrap_or("") };
                Ok(value.as_bytes().to_vec())
            })?;
            publish_output(secret, out_ptr, out_len);
            Ok(())
        },
    )
}

/// Adds a credential to the in-memory vault and returns its id in
/// `*out_id`. `service` must be non-empty; empty `url`/`notes` mean none.
/// Call `stgplus_vault_save` to persist.
///
/// # Safety
/// See the caller contract in the header.
#[no_mangle]
pub unsafe extern "C" fn stgplus_vault_add(
    handle: u64,
    fields: *const StgplusCredentialFields,
    out_id: *mut u64,
) -> i32 {
    reset_slot(out_id, 0);
    contain(
        || reset_slot(out_id, 0),
        || {
            if fields.is_null() || out_id.is_null() {
                return Err(STGPLUS_ERR_NULL_ARG);
            }
            let f = &*fields;
            // Validate everything in place before any secret is copied, so
            // no error path below can drop an unwiped copy.
            let service = borrow_text(f.service)?;
            let username = borrow_text(f.username)?;
            let password = borrow_text(f.password)?;
            let url = borrow_text(f.url)?;
            let notes = borrow_text(f.notes)?;
            if service.is_empty() {
                return Err(STGPLUS_ERR_INVALID_ARG);
            }
            let id = with_session(handle, |s| {
                if s.vault.len() >= MAX_ENTRIES as usize {
                    return Err(STGPLUS_ERR_INVALID_ARG);
                }
                // Cannot fail after the checks above; ownership of the
                // password/notes copies moves into zeroizing storage.
                s.vault
                    .add_credential(service, username, password, optional(url), optional(notes))
                    .map_err(|e| vault_code(&e))
            })?;
            out_id.write(id);
            Ok(())
        },
    )
}

/// Updates the fields of credential `id` selected by `mask` (a non-zero
/// OR of `STGPLUS_FIELD_*`); the other fields of `fields` are ignored. A
/// selected empty `url`/`notes` clears it; a selected `service` must be
/// non-empty. Call `stgplus_vault_save` to persist.
///
/// # Safety
/// See the caller contract in the header.
#[no_mangle]
pub unsafe extern "C" fn stgplus_vault_update(
    handle: u64,
    id: u64,
    mask: u32,
    fields: *const StgplusCredentialFields,
) -> i32 {
    contain(
        || {},
        || {
            if fields.is_null() {
                return Err(STGPLUS_ERR_NULL_ARG);
            }
            if mask == 0 || mask & !ALL_FIELDS != 0 {
                return Err(STGPLUS_ERR_INVALID_ARG);
            }
            let f = &*fields;
            let pick = |bit: u32, buf: StgplusBuf| -> Result<Option<&str>, i32> {
                if mask & bit != 0 {
                    borrow_text(buf).map(Some)
                } else {
                    Ok(None)
                }
            };
            let service = pick(STGPLUS_FIELD_SERVICE, f.service)?;
            let username = pick(STGPLUS_FIELD_USERNAME, f.username)?;
            let password = pick(STGPLUS_FIELD_PASSWORD, f.password)?;
            let url = pick(STGPLUS_FIELD_URL, f.url)?;
            let notes = pick(STGPLUS_FIELD_NOTES, f.notes)?;
            if service == Some("") {
                return Err(STGPLUS_ERR_INVALID_ARG);
            }
            // CredentialUpdate wipes its password/notes if dropped unapplied.
            let update = CredentialUpdate {
                service: service.map(str::to_owned),
                username: username.map(str::to_owned),
                password: password.map(str::to_owned),
                url: url.map(optional),
                notes: notes.map(optional),
            };
            with_session(handle, |s| s.vault.update_credential(id, update).map_err(|e| vault_code(&e)))
        },
    )
}

/// Deletes credential `id` from the in-memory vault. Call
/// `stgplus_vault_save` to persist.
///
#[no_mangle]
pub extern "C" fn stgplus_vault_delete(handle: u64, id: u64) -> i32 {
    contain(
        || {},
        || with_session(handle, |s| s.vault.delete_credential(id).map_err(|e| vault_code(&e))),
    )
}

#[cfg(test)]
#[path = "ffi_vault_tests.rs"]
mod tests;
