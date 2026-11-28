//! Tests for the vault FFI (`super`). They call the exported functions
//! exactly as C/Swift would. Every test uses its own temp directory and
//! synthetic credentials/passphrases only.
//!
//! Each create/open/save runs scrypt (slow in debug builds), so tests
//! batch their checks to keep that count low.

use std::fs;
use std::path::{Path, PathBuf};
use std::ptr;

use rand::RngCore;

use super::*;
use crate::ffi::stgplus_free;
use crate::vault::{backup_path_for, lock_path_for};

const PASS: &[u8] = b"synthetic-master-passphrase";
const SECRET_MARKER: &str = "SYNTHETIC-SECRET-MARKER";

// ---------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let mut rnd = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut rnd);
        let name: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("stegoplus-ffi-vault-test-{name}"));
        fs::create_dir(&dir).expect("create test dir");
        TestDir(dir)
    }
    fn vault_path(&self) -> PathBuf {
        self.0.join("photo.png")
    }
    fn names(&self) -> Vec<String> {
        let mut names: Vec<String> =
            fs::read_dir(&self.0).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        names
    }
    fn temp_files(&self) -> Vec<String> {
        self.names().into_iter().filter(|n| n.contains(".tmp-")).collect()
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn cover_png(width: u32, height: u32) -> Vec<u8> {
    use image::{DynamicImage, ImageBuffer, Rgba};
    use std::io::Cursor;
    let img: ImageBuffer<Rgba<u8>, Vec<u8>> = ImageBuffer::from_fn(width, height, |x, y| {
        Rgba([(x % 256) as u8, (y % 256) as u8, (x.wrapping_add(y) % 256) as u8, 255])
    });
    let mut cursor = Cursor::new(Vec::new());
    DynamicImage::ImageRgba8(img).write_to(&mut cursor, image::ImageFormat::Png).unwrap();
    cursor.into_inner()
}

fn roomy_cover() -> Vec<u8> {
    cover_png(128, 128)
}

fn path_bytes(p: &Path) -> Vec<u8> {
    p.to_str().unwrap().as_bytes().to_vec()
}

/// Non-NULL value preloaded into output slots so tests can see that error
/// paths reset them. Never dereferenced.
fn sentinel() -> *mut u8 {
    ptr::NonNull::<u8>::dangling().as_ptr()
}

fn buf(bytes: &[u8]) -> StgplusBuf {
    StgplusBuf { ptr: if bytes.is_empty() { ptr::null() } else { bytes.as_ptr() }, len: bytes.len() }
}

/// Owned field values, lent to the FFI as a `StgplusCredentialFields`.
#[derive(Default)]
struct Fields {
    service: Vec<u8>,
    username: Vec<u8>,
    password: Vec<u8>,
    url: Vec<u8>,
    notes: Vec<u8>,
}

impl Fields {
    fn new(service: &str, username: &str, password: &str, url: &str, notes: &str) -> Self {
        Fields {
            service: service.into(),
            username: username.into(),
            password: password.into(),
            url: url.into(),
            notes: notes.into(),
        }
    }
    fn c(&self) -> StgplusCredentialFields {
        StgplusCredentialFields {
            service: buf(&self.service),
            username: buf(&self.username),
            password: buf(&self.password),
            url: buf(&self.url),
            notes: buf(&self.notes),
        }
    }
}

#[derive(Debug, PartialEq)]
struct Summary {
    id: u64,
    updated_at: i64,
    service: String,
    username: String,
    url: String,
}

/// Decoder for the documented `stgplus_vault_list` format. Panics on any
/// malformed or trailing byte.
fn decode_summaries(bytes: &[u8]) -> Vec<Summary> {
    let mut pos = 0;
    let mut take = |n: usize| {
        let s = &bytes[pos..pos + n];
        pos += n;
        s
    };
    let count = u32::from_le_bytes(take(4).try_into().unwrap());
    let mut out = Vec::new();
    for _ in 0..count {
        let id = u64::from_le_bytes(take(8).try_into().unwrap());
        let updated_at = i64::from_le_bytes(take(8).try_into().unwrap());
        let mut text = || {
            let len = u32::from_le_bytes(take(4).try_into().unwrap()) as usize;
            String::from_utf8(take(len).to_vec()).unwrap()
        };
        let (service, username, url) = (text(), text(), text());
        out.push(Summary { id, updated_at, service, username, url });
    }
    assert_eq!(pos, bytes.len(), "no trailing bytes");
    out
}

/// Copies an FFI output buffer and frees it, checking the documented
/// output state for the return code.
fn take_output(code: i32, out: *mut u8, out_len: usize) -> Vec<u8> {
    if code != STGPLUS_OK {
        assert!(out.is_null() && out_len == 0, "error path must leave (NULL, 0), code {code}");
        return Vec::new();
    }
    if out_len == 0 {
        assert!(out.is_null());
        return Vec::new();
    }
    let v = unsafe { std::slice::from_raw_parts(out, out_len) }.to_vec();
    unsafe { stgplus_free(out, out_len) };
    v
}

fn create(path: &Path, cover: &[u8], pass: &[u8]) -> (i32, u64) {
    let p = path_bytes(path);
    let mut handle = 77u64;
    let code = unsafe {
        stgplus_vault_create(p.as_ptr(), p.len(), cover.as_ptr(), cover.len(), pass.as_ptr(), pass.len(), &mut handle)
    };
    if code != STGPLUS_OK {
        assert_eq!(handle, 0, "failed create must leave handle 0");
    } else {
        assert_ne!(handle, 0);
    }
    (code, handle)
}

fn open(path: &Path, pass: &[u8]) -> (i32, u64, i32) {
    let p = path_bytes(path);
    let mut handle = 77u64;
    let mut from_backup = 77i32;
    let code =
        unsafe { stgplus_vault_open(p.as_ptr(), p.len(), pass.as_ptr(), pass.len(), &mut handle, &mut from_backup) };
    if code != STGPLUS_OK {
        assert_eq!((handle, from_backup), (0, 0), "failed open must reset outputs");
    }
    (code, handle, from_backup)
}

fn list(handle: u64, query: &str) -> (i32, Vec<Summary>) {
    let mut out = sentinel();
    let mut out_len = 999usize;
    let q = query.as_bytes();
    let code = unsafe { stgplus_vault_list(handle, buf(q).ptr, q.len(), &mut out, &mut out_len) };
    let bytes = take_output(code, out, out_len);
    (code, if code == STGPLUS_OK { decode_summaries(&bytes) } else { Vec::new() })
}

fn list_raw(handle: u64) -> Vec<u8> {
    let mut out = sentinel();
    let mut out_len = 999usize;
    let code = unsafe { stgplus_vault_list(handle, ptr::null(), 0, &mut out, &mut out_len) };
    assert_eq!(code, STGPLUS_OK);
    take_output(code, out, out_len)
}

fn secret(handle: u64, id: u64, field: u32) -> (i32, String) {
    let mut out = sentinel();
    let mut out_len = 999usize;
    let code = unsafe { stgplus_vault_get_secret(handle, id, field, &mut out, &mut out_len) };
    (code, String::from_utf8(take_output(code, out, out_len)).unwrap())
}

fn add(handle: u64, fields: &Fields) -> (i32, u64) {
    let c = fields.c();
    let mut id = 77u64;
    let code = unsafe { stgplus_vault_add(handle, &c, &mut id) };
    if code != STGPLUS_OK {
        assert_eq!(id, 0, "failed add must leave id 0");
    }
    (code, id)
}

fn update(handle: u64, id: u64, mask: u32, fields: &Fields) -> i32 {
    let c = fields.c();
    unsafe { stgplus_vault_update(handle, id, mask, &c) }
}

fn save(handle: u64) -> i32 {
    let mut synced = 77i32;
    let code = unsafe { stgplus_vault_save(handle, &mut synced) };
    if code == STGPLUS_OK {
        assert!(synced == 0 || synced == 1);
    } else {
        assert_eq!(synced, 0, "failed save must leave out_synced 0");
    }
    code
}

fn reload(handle: u64) -> (i32, i32) {
    let mut from_backup = 77i32;
    let code = unsafe { stgplus_vault_reload(handle, &mut from_backup) };
    (code, from_backup)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

// ---------------------------------------------------------------------
// Generators
// ---------------------------------------------------------------------

fn generate(f: unsafe extern "C" fn(*mut *mut u8, *mut usize) -> i32) -> String {
    let mut out = sentinel();
    let mut out_len = 999usize;
    let code = unsafe { f(&mut out, &mut out_len) };
    assert_eq!(code, STGPLUS_OK);
    String::from_utf8(take_output(code, out, out_len)).unwrap()
}

#[test]
fn generators_return_core_defaults_and_free_cleanly() {
    let a = generate(stgplus_generate_password);
    let b = generate(stgplus_generate_password);
    assert_eq!(a.chars().count(), 28);
    assert_ne!(a, b, "independent CSPRNG draws");
    assert!(a.chars().any(|c| c.is_ascii_lowercase()));
    assert!(a.chars().any(|c| c.is_ascii_uppercase()));
    assert!(a.chars().any(|c| c.is_ascii_digit()));
    assert!(a.chars().any(|c| c.is_ascii_punctuation()));

    let phrase = generate(stgplus_generate_passphrase);
    let words: Vec<&str> = phrase.split(' ').collect();
    assert_eq!(words.len(), 6);
    assert!(words.iter().all(|w| !w.is_empty()));

    // NULL output slots: rejected, and the non-NULL slot is still reset.
    let mut out_len = 999usize;
    assert_eq!(unsafe { stgplus_generate_password(ptr::null_mut(), &mut out_len) }, STGPLUS_ERR_NULL_ARG);
    assert_eq!(out_len, 0);
    let mut out = sentinel();
    assert_eq!(unsafe { stgplus_generate_passphrase(&mut out, ptr::null_mut()) }, STGPLUS_ERR_NULL_ARG);
    assert!(out.is_null());
}

// ---------------------------------------------------------------------
// Complete workflow
// ---------------------------------------------------------------------

#[test]
fn full_credential_workflow_persists_across_sessions() {
    let dir = TestDir::new();
    let path = dir.vault_path();
    let (code, h) = create(&path, &roomy_cover(), PASS);
    assert_eq!(code, STGPLUS_OK);
    assert_eq!(list(h, "").1, vec![], "new vault is empty");

    let pw_mail = format!("{SECRET_MARKER}-mail-pw");
    let notes_mail = format!("{SECRET_MARKER}-mail-notes");
    let (c1, mail) = add(h, &Fields::new("Mail", "alice@example.test", &pw_mail, "https://mail.example.test", &notes_mail));
    let (c2, bank) = add(h, &Fields::new("Bank", "alice-b", &format!("{SECRET_MARKER}-bank-pw"), "", ""));
    assert_eq!((c1, c2), (STGPLUS_OK, STGPLUS_OK));
    assert_ne!(mail, bank);

    // Summaries: all fields except secrets; empty url reads back empty.
    let mut all = list(h, "").1;
    all.sort_by(|a, b| a.service.cmp(&b.service));
    assert_eq!(all.len(), 2);
    assert_eq!((all[0].id, all[0].service.as_str(), all[0].username.as_str(), all[0].url.as_str()), (bank, "Bank", "alice-b", ""));
    assert_eq!((all[1].id, all[1].url.as_str()), (mail, "https://mail.example.test"));
    assert!(all[1].updated_at > 0);
    let raw = list_raw(h);
    assert!(!contains(&raw, SECRET_MARKER.as_bytes()), "list must not carry passwords or notes");

    // Search: service, username, url; case-insensitive; no match.
    let ids = |q: &str| list(h, q).1.into_iter().map(|s| s.id).collect::<Vec<_>>();
    assert_eq!(ids("BANK"), vec![bank]);
    assert_eq!(ids("alice@"), vec![mail]);
    assert_eq!(ids("mail.example"), vec![mail]);
    assert_eq!(ids("nothing-matches"), Vec::<u64>::new());
    assert_eq!(ids(SECRET_MARKER), Vec::<u64>::new(), "search must not match secrets");

    // Explicit secret retrieval.
    assert_eq!(secret(h, mail, STGPLUS_FIELD_PASSWORD), (STGPLUS_OK, pw_mail.clone()));
    assert_eq!(secret(h, mail, STGPLUS_FIELD_NOTES), (STGPLUS_OK, notes_mail));
    assert_eq!(secret(h, bank, STGPLUS_FIELD_NOTES), (STGPLUS_OK, String::new()), "absent notes");

    // Update: new password, clear url and notes; untouched fields stay.
    let new_pw = generate(stgplus_generate_password);
    let mask = STGPLUS_FIELD_PASSWORD | STGPLUS_FIELD_URL | STGPLUS_FIELD_NOTES;
    let upd = Fields { password: new_pw.clone().into(), service: b"ignored, not in mask".to_vec(), ..Default::default() };
    assert_eq!(update(h, mail, mask, &upd), STGPLUS_OK);
    assert_eq!(secret(h, mail, STGPLUS_FIELD_PASSWORD).1, new_pw);
    assert_eq!(secret(h, mail, STGPLUS_FIELD_NOTES).1, "");
    let m = list(h, "").1.into_iter().find(|s| s.id == mail).unwrap();
    assert_eq!((m.service.as_str(), m.username.as_str(), m.url.as_str()), ("Mail", "alice@example.test", ""));

    // Delete, then persist and lock.
    assert_eq!(stgplus_vault_delete(h, bank), STGPLUS_OK);
    assert_eq!(stgplus_vault_delete(h, bank), STGPLUS_ERR_NOT_FOUND);
    assert_eq!(save(h), STGPLUS_OK);
    assert_eq!(stgplus_vault_close(h), STGPLUS_OK);

    // Nothing plaintext on disk.
    for name in dir.names() {
        let bytes = fs::read(dir.0.join(&name)).unwrap();
        assert!(!contains(&bytes, SECRET_MARKER.as_bytes()), "{name} holds plaintext");
        assert!(!contains(&bytes, new_pw.as_bytes()), "{name} holds plaintext");
    }

    // A new session sees exactly the saved state.
    let (code, h2, from_backup) = open(&path, PASS);
    assert_eq!((code, from_backup), (STGPLUS_OK, 0));
    assert_ne!(h2, h, "handles are never reused");
    let after = list(h2, "").1;
    assert_eq!(after.len(), 1);
    assert_eq!((after[0].id, after[0].url.as_str()), (mail, ""));
    assert_eq!(secret(h2, mail, STGPLUS_FIELD_PASSWORD).1, new_pw);
    assert_eq!(stgplus_vault_close(h2), STGPLUS_OK);
}

// ---------------------------------------------------------------------
// Handles
// ---------------------------------------------------------------------

#[test]
fn handles_are_invalid_before_issue_and_after_close() {
    let dir = TestDir::new();
    let (code, h) = create(&dir.vault_path(), &roomy_cover(), PASS);
    assert_eq!(code, STGPLUS_OK);
    let (_, id) = add(h, &Fields::new("Svc", "u", "p", "", ""));

    // Concurrent calls on one session are serialized; close from another
    // thread while they run must not crash or corrupt anything.
    let workers: Vec<_> = (0..4)
        .map(|_| {
            std::thread::spawn(move || {
                for _ in 0..200 {
                    let (code, _) = list(h, "svc");
                    assert!(code == STGPLUS_OK || code == STGPLUS_ERR_INVALID_HANDLE);
                }
            })
        })
        .collect();
    assert_eq!(stgplus_vault_close(h), STGPLUS_OK);
    for w in workers {
        w.join().unwrap();
    }

    for bad in [h, 0, u64::MAX] {
        assert_eq!(stgplus_vault_close(bad), STGPLUS_ERR_INVALID_HANDLE, "close {bad}");
        assert_eq!(list(bad, "").0, STGPLUS_ERR_INVALID_HANDLE);
        assert_eq!(secret(bad, id, STGPLUS_FIELD_PASSWORD).0, STGPLUS_ERR_INVALID_HANDLE);
        assert_eq!(add(bad, &Fields::new("S", "", "", "", "")).0, STGPLUS_ERR_INVALID_HANDLE);
        assert_eq!(update(bad, id, STGPLUS_FIELD_USERNAME, &Fields::default()), STGPLUS_ERR_INVALID_HANDLE);
        assert_eq!(stgplus_vault_delete(bad, id), STGPLUS_ERR_INVALID_HANDLE);
        assert_eq!(save(bad), STGPLUS_ERR_INVALID_HANDLE);
        assert_eq!(reload(bad), (STGPLUS_ERR_INVALID_HANDLE, 0));
        assert_eq!(stgplus_vault_restore_backup(bad), STGPLUS_ERR_INVALID_HANDLE);
    }
}

// ---------------------------------------------------------------------
// Invalid arguments
// ---------------------------------------------------------------------

#[test]
fn invalid_and_null_arguments_are_rejected_without_side_effects() {
    let dir = TestDir::new();
    let path = dir.vault_path();
    let p = path_bytes(&path);
    let cover = roomy_cover();
    let null = ptr::null::<u8>();
    let mut handle = 77u64;

    // create/open: NULL or empty inputs, NULL out_handle. All rejected
    // before touching the filesystem.
    let create_cases: [(*const u8, usize, *const u8, usize, *const u8, usize, i32); 5] = [
        (null, p.len(), cover.as_ptr(), cover.len(), PASS.as_ptr(), PASS.len(), STGPLUS_ERR_NULL_ARG),
        (p.as_ptr(), p.len(), null, cover.len(), PASS.as_ptr(), PASS.len(), STGPLUS_ERR_NULL_ARG),
        (p.as_ptr(), p.len(), cover.as_ptr(), cover.len(), null, PASS.len(), STGPLUS_ERR_NULL_ARG),
        (p.as_ptr(), p.len(), cover.as_ptr(), cover.len(), PASS.as_ptr(), 0, STGPLUS_ERR_INVALID_ARG),
        (p.as_ptr(), isize::MAX as usize + 1, cover.as_ptr(), cover.len(), PASS.as_ptr(), PASS.len(), STGPLUS_ERR_INVALID_ARG),
    ];
    for (i, (pp, pl, cp, cl, sp, sl, want)) in create_cases.into_iter().enumerate() {
        handle = 77;
        assert_eq!(unsafe { stgplus_vault_create(pp, pl, cp, cl, sp, sl, &mut handle) }, want, "create case {i}");
        assert_eq!(handle, 0, "create case {i}");
    }
    assert_eq!(
        unsafe { stgplus_vault_create(p.as_ptr(), p.len(), cover.as_ptr(), cover.len(), PASS.as_ptr(), PASS.len(), ptr::null_mut()) },
        STGPLUS_ERR_NULL_ARG
    );
    let nul_path = b"/tmp/has\0nul.png";
    assert_eq!(
        unsafe { stgplus_vault_open(nul_path.as_ptr(), nul_path.len(), PASS.as_ptr(), PASS.len(), &mut handle, ptr::null_mut()) },
        STGPLUS_ERR_INVALID_ARG
    );
    assert_eq!(
        unsafe { stgplus_vault_open(p.as_ptr(), p.len(), PASS.as_ptr(), PASS.len(), ptr::null_mut(), ptr::null_mut()) },
        STGPLUS_ERR_NULL_ARG
    );
    assert!(dir.names().is_empty(), "rejected calls must not create files: {:?}", dir.names());

    // In-session argument checks.
    let (code, h) = create(&path, &cover, PASS);
    assert_eq!(code, STGPLUS_OK);
    let (_, id) = add(h, &Fields::new("Keep", "user", "pw", "", ""));

    let mut out_id = 77u64;
    assert_eq!(unsafe { stgplus_vault_add(h, ptr::null(), &mut out_id) }, STGPLUS_ERR_NULL_ARG);
    assert_eq!(out_id, 0);
    let ok_fields = Fields::new("S", "", "", "", "");
    assert_eq!(unsafe { stgplus_vault_add(h, &ok_fields.c(), ptr::null_mut()) }, STGPLUS_ERR_NULL_ARG);

    let too_long = "x".repeat(MAX_FIELD_LEN + 1);
    let bad_utf8 = Fields { service: vec![b'S', 0xFF, 0xFE], ..Default::default() };
    let null_with_len = StgplusCredentialFields { password: StgplusBuf { ptr: null, len: 3 }, ..ok_fields.c() };
    for (i, f) in [
        Fields::new("", "u", "p", "", ""),         // empty service
        Fields::new("S", "u", &too_long, "", ""),  // oversized secret
        Fields::new("S", "u", "p", "", &too_long), // oversized notes
        bad_utf8,
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(add(h, f).0, STGPLUS_ERR_INVALID_ARG, "add case {i}");
    }
    assert_eq!(unsafe { stgplus_vault_add(h, &null_with_len, &mut out_id) }, STGPLUS_ERR_NULL_ARG);

    assert_eq!(update(h, id, 0, &Fields::default()), STGPLUS_ERR_INVALID_ARG, "empty mask");
    assert_eq!(update(h, id, 1 << 5, &Fields::default()), STGPLUS_ERR_INVALID_ARG, "unknown bit");
    assert_eq!(update(h, id, STGPLUS_FIELD_SERVICE, &Fields::default()), STGPLUS_ERR_INVALID_ARG, "empty service");
    assert_eq!(update(h, id, STGPLUS_FIELD_PASSWORD, &Fields::new("", "", &too_long, "", "")), STGPLUS_ERR_INVALID_ARG);
    assert_eq!(unsafe { stgplus_vault_update(h, id, STGPLUS_FIELD_USERNAME, ptr::null()) }, STGPLUS_ERR_NULL_ARG);
    assert_eq!(update(h, id ^ 1, STGPLUS_FIELD_USERNAME, &Fields::default()), STGPLUS_ERR_NOT_FOUND);

    for field in [0, STGPLUS_FIELD_SERVICE, STGPLUS_FIELD_PASSWORD | STGPLUS_FIELD_NOTES] {
        assert_eq!(secret(h, id, field).0, STGPLUS_ERR_INVALID_ARG, "secret field {field}");
    }
    assert_eq!(secret(h, id ^ 1, STGPLUS_FIELD_PASSWORD).0, STGPLUS_ERR_NOT_FOUND);
    assert_eq!(stgplus_vault_delete(h, id ^ 1), STGPLUS_ERR_NOT_FOUND);

    let mut out_len = 999usize;
    assert_eq!(unsafe { stgplus_vault_list(h, null, 0, ptr::null_mut(), &mut out_len) }, STGPLUS_ERR_NULL_ARG);
    assert_eq!(out_len, 0);
    let mut out = sentinel();
    let bad_query = [0xFFu8];
    assert_eq!(unsafe { stgplus_vault_list(h, bad_query.as_ptr(), 1, &mut out, &mut out_len) }, STGPLUS_ERR_INVALID_ARG);
    assert!(out.is_null() && out_len == 0);
    assert_eq!(unsafe { stgplus_vault_list(h, null, 4, &mut out, &mut out_len) }, STGPLUS_ERR_NULL_ARG);

    // None of the rejected calls changed the vault.
    let left = list(h, "").1;
    assert_eq!(left.len(), 1);
    assert_eq!((left[0].id, left[0].username.as_str()), (id, "user"));
    assert_eq!(secret(h, id, STGPLUS_FIELD_PASSWORD).1, "pw");
    assert_eq!(stgplus_vault_close(h), STGPLUS_OK);
}

// ---------------------------------------------------------------------
// Passphrase, missing and corrupted files
// ---------------------------------------------------------------------

#[test]
fn wrong_passphrase_missing_and_corrupted_files_return_no_session() {
    let dir = TestDir::new();
    let path = dir.vault_path();
    assert_eq!(open(&path, PASS).0, STGPLUS_ERR_NOT_FOUND, "no vault yet");

    let (code, h) = create(&path, &roomy_cover(), PASS);
    assert_eq!(code, STGPLUS_OK);
    assert_eq!(stgplus_vault_close(h), STGPLUS_OK);
    assert_eq!(open(&path, b"wrong-synthetic-passphrase").0, STGPLUS_ERR_OPERATION);

    // A plain PNG (no hidden vault) and a non-PNG file, with no backup.
    fs::write(&path, cover_png(16, 16)).unwrap();
    assert_eq!(open(&path, PASS).0, STGPLUS_ERR_OPERATION);
    fs::write(&path, b"definitely not a png").unwrap();
    assert_eq!(open(&path, PASS).0, STGPLUS_ERR_OPERATION);
}

// ---------------------------------------------------------------------
// Conflicts and locking
// ---------------------------------------------------------------------

#[test]
fn stale_session_save_is_a_conflict_and_keeps_its_changes() {
    let dir = TestDir::new();
    let path = dir.vault_path();
    let (code, a) = create(&path, &roomy_cover(), PASS);
    assert_eq!(code, STGPLUS_OK);
    let (code, b, _) = open(&path, PASS);
    assert_eq!(code, STGPLUS_OK);

    let (_, from_a) = add(a, &Fields::new("FromA", "", "pa", "", ""));
    assert_eq!(save(a), STGPLUS_OK);
    let on_disk = fs::read(&path).unwrap();

    // B loaded the version before A's save.
    let (_, from_b) = add(b, &Fields::new("FromB", "", "pb", "", ""));
    assert_eq!(save(b), STGPLUS_ERR_CONFLICT);
    assert_eq!(fs::read(&path).unwrap(), on_disk, "conflict must not write");
    assert!(dir.temp_files().is_empty());
    assert_eq!(list(b, "").1.iter().map(|s| s.id).collect::<Vec<_>>(), vec![from_b], "B keeps its unsaved change");
    assert_eq!(save(b), STGPLUS_ERR_CONFLICT, "never resolved by retrying");

    // Reload discards B's change and picks up A's save; then B can save.
    assert_eq!(reload(b), (STGPLUS_OK, 0));
    assert_eq!(list(b, "").1.iter().map(|s| s.id).collect::<Vec<_>>(), vec![from_a]);
    add(b, &Fields::new("FromB2", "", "pb2", "", ""));
    assert_eq!(save(b), STGPLUS_OK);

    // Now A is the stale one.
    assert_eq!(save(a), STGPLUS_ERR_CONFLICT);
    for h in [a, b] {
        assert_eq!(stgplus_vault_close(h), STGPLUS_OK);
    }
}

#[test]
fn held_lock_returns_locked_then_save_succeeds_after_release() {
    let dir = TestDir::new();
    let path = dir.vault_path();
    let (code, h) = create(&path, &roomy_cover(), PASS);
    assert_eq!(code, STGPLUS_OK);
    add(h, &Fields::new("Svc", "", "pw", "", ""));
    let before = fs::read(&path).unwrap();

    let lock = fs::OpenOptions::new().read(true).write(true).open(lock_path_for(&path).unwrap()).unwrap();
    lock.try_lock().expect("test takes the vault lock");
    assert_eq!(save(h), STGPLUS_ERR_LOCKED);
    assert_eq!(stgplus_vault_restore_backup(h), STGPLUS_ERR_LOCKED);
    let other = dir.0.join("other.png");
    assert_eq!(create(&other, &roomy_cover(), PASS).0, STGPLUS_OK, "lock is per vault");
    assert_eq!(fs::read(&path).unwrap(), before, "locked save must not write");
    drop(lock);

    assert_eq!(save(h), STGPLUS_OK, "in-memory change survived the failed save");
    assert_eq!(stgplus_vault_close(h), STGPLUS_OK);
}

// ---------------------------------------------------------------------
// Failure cleanup
// ---------------------------------------------------------------------

#[test]
fn failed_create_and_save_leave_files_and_session_intact() {
    let dir = TestDir::new();
    let path = dir.vault_path();

    // Unusable covers: too small, not a PNG, over the size limit.
    assert_eq!(create(&path, &cover_png(4, 4), PASS).0, STGPLUS_ERR_IMAGE);
    assert_eq!(create(&path, b"not a png at all", PASS).0, STGPLUS_ERR_IMAGE);
    let mut huge = cover_png(8, 8);
    huge[16..20].copy_from_slice(&100_000u32.to_be_bytes()); // IHDR width
    assert_eq!(create(&path, &huge, PASS).0, STGPLUS_ERR_IMAGE);
    assert!(!path.exists());
    assert!(dir.temp_files().is_empty());

    // A cover with room for an empty vault but not for a large entry.
    let (code, h) = create(&path, &cover_png(40, 40), PASS);
    assert_eq!(code, STGPLUS_OK);
    assert_eq!(create(&path, &roomy_cover(), PASS).0, STGPLUS_ERR_ALREADY_EXISTS);
    let before = fs::read(&path).unwrap();

    let big_notes = "n".repeat(1000);
    let (_, id) = add(h, &Fields::new("Big", "", "pw", "", &big_notes));
    assert_eq!(save(h), STGPLUS_ERR_IMAGE);
    assert_eq!(fs::read(&path).unwrap(), before, "failed save leaves the primary");
    assert!(!backup_path_for(&path).unwrap().exists(), "failed save writes no backup");
    assert!(dir.temp_files().is_empty(), "temp files cleaned: {:?}", dir.names());
    assert_eq!(secret(h, id, STGPLUS_FIELD_NOTES).1, big_notes, "session keeps the change");

    // Fix the cause in memory and save again.
    assert_eq!(update(h, id, STGPLUS_FIELD_NOTES, &Fields::default()), STGPLUS_OK);
    assert_eq!(save(h), STGPLUS_OK);
    assert_eq!(stgplus_vault_close(h), STGPLUS_OK);
}

// ---------------------------------------------------------------------
// Backup and recovery
// ---------------------------------------------------------------------

#[test]
fn corrupted_primary_opens_read_only_from_backup_until_restored() {
    let dir = TestDir::new();
    let path = dir.vault_path();
    let (code, h) = create(&path, &roomy_cover(), PASS);
    assert_eq!(code, STGPLUS_OK);
    let (_, first) = add(h, &Fields::new("First", "", "p1", "", ""));
    assert_eq!(save(h), STGPLUS_OK);
    // Restore is refused while the primary still opens.
    assert_eq!(stgplus_vault_restore_backup(h), STGPLUS_ERR_REFUSED);
    add(h, &Fields::new("Second", "", "p2", "", ""));
    assert_eq!(save(h), STGPLUS_OK); // .bak now holds {First}
    assert_eq!(stgplus_vault_close(h), STGPLUS_OK);

    fs::write(&path, b"corrupted primary").unwrap();
    let (code, h, from_backup) = open(&path, PASS);
    assert_eq!((code, from_backup), (STGPLUS_OK, 1));
    assert_eq!(list(h, "").1.iter().map(|s| s.id).collect::<Vec<_>>(), vec![first]);
    add(h, &Fields::new("Third", "", "p3", "", ""));
    assert_eq!(save(h), STGPLUS_ERR_REFUSED, "backup sessions are read-only");
    assert_eq!(fs::read(&path).unwrap(), b"corrupted primary");

    assert_eq!(stgplus_vault_restore_backup(h), STGPLUS_OK);
    assert!(
        dir.names().iter().any(|n| n.contains(".unreadable-")),
        "corrupted primary kept as quarantine copy: {:?}",
        dir.names()
    );
    assert_eq!(save(h), STGPLUS_OK, "restored session can save (keeps Third)");
    assert_eq!(stgplus_vault_close(h), STGPLUS_OK);

    let (code, h, from_backup) = open(&path, PASS);
    assert_eq!((code, from_backup), (STGPLUS_OK, 0));
    let mut names: Vec<String> = list(h, "").1.into_iter().map(|s| s.service).collect();
    names.sort();
    assert_eq!(names, vec!["First", "Third"]);
    assert_eq!(stgplus_vault_close(h), STGPLUS_OK);
}

// ---------------------------------------------------------------------
// Export (Phase 3E)
// ---------------------------------------------------------------------

fn export(handle: u64) -> (i32, Vec<u8>) {
    let mut out = sentinel();
    let mut out_len = 999usize;
    let code = unsafe { stgplus_vault_export_image(handle, &mut out, &mut out_len) };
    (code, take_output(code, out, out_len))
}

#[test]
fn export_returns_the_exact_saved_file_which_opens_as_an_independent_copy() {
    let dir = TestDir::new();
    let path = dir.vault_path();
    let (code, h) = create(&path, &roomy_cover(), PASS);
    assert_eq!(code, STGPLUS_OK);

    // A newly created vault exports the file create wrote.
    let (code, created) = export(h);
    assert_eq!(code, STGPLUS_OK);
    assert_eq!(created, fs::read(&path).unwrap());

    let (_, first) = add(h, &Fields::new("First", "user", SECRET_MARKER, "", "note"));
    assert_eq!(save(h), STGPLUS_OK);
    let names_before = dir.names();
    let (code, exported) = export(h);
    assert_eq!(code, STGPLUS_OK);
    assert_eq!(exported, fs::read(&path).unwrap(), "export is byte-for-byte the saved file");
    assert!(exported.starts_with(b"\x89PNG\r\n\x1a\n"));
    assert!(!contains(&exported, SECRET_MARKER.as_bytes()), "no plaintext in the exported image");

    // Unsaved in-memory changes are not exported, and export writes nothing.
    add(h, &Fields::new("Unsaved", "", "p2", "", ""));
    let (code, again) = export(h);
    assert_eq!(code, STGPLUS_OK);
    assert_eq!(again, exported);
    assert_eq!(dir.names(), names_before, "export creates no files");
    assert_eq!(fs::read(&path).unwrap(), exported, "export leaves the vault file unchanged");
    assert_eq!(stgplus_vault_close(h), STGPLUS_OK);

    // The copy opens elsewhere with the same reader and passphrase only.
    let other = TestDir::new();
    let copy = other.0.join("IMG_1234.png");
    fs::write(&copy, &exported).unwrap();
    let (code, _, _) = open(&copy, b"wrong-synthetic-passphrase");
    assert_eq!(code, STGPLUS_ERR_OPERATION);
    let (code, c, from_backup) = open(&copy, PASS);
    assert_eq!((code, from_backup), (STGPLUS_OK, 0));
    let summaries = list(c, "").1;
    assert_eq!(summaries.iter().map(|s| s.id).collect::<Vec<_>>(), vec![first]);
    assert_eq!(secret(c, first, STGPLUS_FIELD_PASSWORD), (STGPLUS_OK, SECRET_MARKER.to_owned()));

    // Copies are independent: saving the copy does not touch the original.
    add(c, &Fields::new("Only in copy", "", "p3", "", ""));
    assert_eq!(save(c), STGPLUS_OK);
    assert_eq!(fs::read(&path).unwrap(), exported);
    assert_eq!(stgplus_vault_close(c), STGPLUS_OK);
}

#[test]
fn export_refuses_invalid_handles_null_outputs_stale_and_backup_sessions() {
    let dir = TestDir::new();
    let path = dir.vault_path();
    assert_eq!(export(0).0, STGPLUS_ERR_INVALID_HANDLE);
    assert_eq!(export(u64::MAX).0, STGPLUS_ERR_INVALID_HANDLE);

    let (code, h) = create(&path, &roomy_cover(), PASS);
    assert_eq!(code, STGPLUS_OK);
    let mut out = sentinel();
    let mut out_len = 999usize;
    assert_eq!(unsafe { stgplus_vault_export_image(h, ptr::null_mut(), &mut out_len) }, STGPLUS_ERR_NULL_ARG);
    assert_eq!(out_len, 0);
    assert_eq!(unsafe { stgplus_vault_export_image(h, &mut out, ptr::null_mut()) }, STGPLUS_ERR_NULL_ARG);
    assert!(out.is_null());

    add(h, &Fields::new("First", "", "p1", "", ""));
    assert_eq!(save(h), STGPLUS_OK);

    // Another session saves: this session's view is stale, so it must not
    // present the newer file as its own saved data.
    let (code, other, _) = open(&path, PASS);
    assert_eq!(code, STGPLUS_OK);
    add(other, &Fields::new("Other", "", "p2", "", ""));
    assert_eq!(save(other), STGPLUS_OK);
    let on_disk = fs::read(&path).unwrap();
    assert_eq!(export(h).0, STGPLUS_ERR_CONFLICT);
    assert_eq!(export(other), (STGPLUS_OK, on_disk.clone()));
    assert_eq!(fs::read(&path).unwrap(), on_disk);
    assert_eq!(stgplus_vault_close(other), STGPLUS_OK);
    assert_eq!(stgplus_vault_close(h), STGPLUS_OK);
    assert_eq!(export(h).0, STGPLUS_ERR_INVALID_HANDLE, "closed handle");

    // Opened from the backup: the primary on disk is the unreadable one.
    let (code, h, _) = open(&path, PASS);
    assert_eq!(code, STGPLUS_OK);
    add(h, &Fields::new("Third", "", "p3", "", ""));
    assert_eq!(save(h), STGPLUS_OK); // .bak = the version with First + Other
    assert_eq!(stgplus_vault_close(h), STGPLUS_OK);
    fs::write(&path, b"corrupted primary").unwrap();
    let (code, h, from_backup) = open(&path, PASS);
    assert_eq!((code, from_backup), (STGPLUS_OK, 1));
    assert_eq!(export(h).0, STGPLUS_ERR_REFUSED);
    assert_eq!(fs::read(&path).unwrap(), b"corrupted primary");
    assert_eq!(stgplus_vault_restore_backup(h), STGPLUS_OK);
    let (code, restored) = export(h);
    assert_eq!(code, STGPLUS_OK);
    assert_eq!(restored, fs::read(&path).unwrap());

    // Missing file.
    fs::remove_file(&path).unwrap();
    assert_eq!(export(h).0, STGPLUS_ERR_NOT_FOUND);
    assert_eq!(stgplus_vault_close(h), STGPLUS_OK);
}

/// Guards the iOS Reveal screen's vault check: decrypting an exported vault
/// through the general Reveal call (`stgplus_extract_decrypt_png`) yields
/// a payload starting with "VLT1" and a NUL byte (high byte of the
/// big-endian format version), which ordinary text messages never contain.
#[test]
fn exported_vault_decrypted_by_reveal_starts_with_vault_marker_and_nul() {
    let dir = TestDir::new();
    let (code, h) = create(&dir.vault_path(), &roomy_cover(), PASS);
    assert_eq!(code, STGPLUS_OK);
    add(h, &Fields::new("Service", "user", SECRET_MARKER, "", ""));
    assert_eq!(save(h), STGPLUS_OK);
    let (code, exported) = export(h);
    assert_eq!(code, STGPLUS_OK);
    assert_eq!(stgplus_vault_close(h), STGPLUS_OK);

    let mut out = sentinel();
    let mut out_len = 999usize;
    let code = unsafe {
        crate::ffi::stgplus_extract_decrypt_png(
            exported.as_ptr(),
            exported.len(),
            PASS.as_ptr(),
            PASS.len(),
            &mut out,
            &mut out_len,
        )
    };
    let plain = take_output(code, out, out_len);
    assert_eq!(code, STGPLUS_OK);
    assert!(plain.starts_with(b"VLT1\0"), "vault payload prefix");
}
