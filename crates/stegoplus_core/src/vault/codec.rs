//! Versioned plaintext (de)serialization of a [`super::Vault`], per
//! `CREDENTIAL_VAULT_FORMAT_DESIGN.md` §3.
//!
//! Byte layout (all multi-byte integers big-endian):
//! ```text
//! magic(4="VLT1") | vault_ver(u16) | entry_count(u32) | entry...
//! entry := id(u64) | updated_at(i64) | field_count(u8) | field...
//! field := tag(u8) | len(u16) | value(len bytes, UTF-8)
//! ```
//! Known tags: SERVICE=1, USERNAME=2, PASSWORD=3, NOTES=4, URL=5. An
//! unrecognized tag is skipped (its length is still honored) rather than
//! rejected, so adding a new tag in a later minor version doesn't break
//! this decoder.
//!
//! `deserialize` never calls `unwrap`/`expect` on bytes it hasn't already
//! bounds-checked — every read goes through [`ByteReader`], which turns a
//! short buffer into [`VaultError::Truncated`] instead of a panic.

use zeroize::Zeroizing;

use super::credential::Credential;
use super::errors::VaultError;
use super::store::Vault;
use super::{MAX_BLOB_LEN, MAX_ENTRIES, MAX_FIELD_LEN};

/// Magic bytes identifying a decrypted plaintext blob as a vault, as
/// opposed to an arbitrary StegoPlus hidden message.
pub const VAULT_MAGIC: [u8; 4] = *b"VLT1";

/// Current (and, as of this phase, only) vault schema version this crate
/// writes and the highest version it will read.
///
/// The design doc describes a future major/minor split within this
/// `u16` for backward-compatible additions, but doesn't specify the
/// split point — not a blocker for v1 (there is only one version to
/// support), but worth settling before a real v2 is introduced.
pub const VAULT_VERSION: u16 = 1;

const TAG_SERVICE: u8 = 1;
const TAG_USERNAME: u8 = 2;
const TAG_PASSWORD: u8 = 3;
const TAG_NOTES: u8 = 4;
const TAG_URL: u8 = 5;

/// Serializes `vault` to the plaintext `VLT1` blob described above.
///
/// This is the plaintext layer only: the returned bytes are what later
/// gets passed to `crypto::encrypt_aes_gcm_scrypt` and embedded — this
/// function never touches disk or the network.
pub fn serialize(vault: &Vault) -> Result<Vec<u8>, VaultError> {
    if vault.len() > MAX_ENTRIES as usize {
        return Err(VaultError::TooManyEntries { declared: vault.len() as u32, max: MAX_ENTRIES });
    }

    // Size the output exactly before allocating it, so the plaintext is
    // written into a single allocation that never reallocates (a growing
    // Vec would leave unwiped partial copies of the plaintext behind in
    // freed memory). Field and blob limits are enforced here too, so no
    // plaintext buffer is allocated at all for a vault that can't encode.
    let mut total: usize = 4 + 2 + 4;
    for cred in vault.iter() {
        total += encoded_entry_len(cred)?;
        if total > MAX_BLOB_LEN {
            return Err(VaultError::BlobTooLarge { len: total, max: MAX_BLOB_LEN });
        }
    }

    // Built inside `Zeroizing` so an unexpected early return wipes it.
    let mut out = Zeroizing::new(Vec::with_capacity(total));
    out.extend_from_slice(&VAULT_MAGIC);
    out.extend_from_slice(&VAULT_VERSION.to_be_bytes());
    out.extend_from_slice(&(vault.len() as u32).to_be_bytes());

    for cred in vault.iter() {
        encode_entry(cred, &mut out)?;
    }
    debug_assert_eq!(out.len(), total, "pre-computed size must match the encoding");

    // Move the buffer out without copying; the emptied wrapper drops
    // harmlessly. The caller now owns (and should wipe) the plaintext.
    Ok(std::mem::take(&mut *out))
}

/// The (tag, value) pairs [`encode_entry`] writes for `cred`, in order.
/// Borrows only; copies nothing.
fn entry_fields(cred: &Credential) -> ([(u8, &[u8]); 5], usize) {
    let mut fields: [(u8, &[u8]); 5] = [(0, &[]); 5];
    let mut n = 0;
    fields[n] = (TAG_SERVICE, cred.service().as_bytes());
    n += 1;
    fields[n] = (TAG_USERNAME, cred.username().as_bytes());
    n += 1;
    fields[n] = (TAG_PASSWORD, cred.password().as_bytes());
    n += 1;
    if let Some(notes) = cred.notes() {
        fields[n] = (TAG_NOTES, notes.as_bytes());
        n += 1;
    }
    if let Some(url) = cred.url() {
        fields[n] = (TAG_URL, url.as_bytes());
        n += 1;
    }
    (fields, n)
}

/// Exact encoded length of one entry; enforces [`MAX_FIELD_LEN`].
fn encoded_entry_len(cred: &Credential) -> Result<usize, VaultError> {
    let (fields, n) = entry_fields(cred);
    let mut len = 8 + 8 + 1;
    for (_, bytes) in &fields[..n] {
        if bytes.len() > MAX_FIELD_LEN {
            return Err(VaultError::FieldTooLarge { len: bytes.len(), max: MAX_FIELD_LEN });
        }
        len += 1 + 2 + bytes.len();
    }
    Ok(len)
}

fn encode_entry(cred: &Credential, out: &mut Vec<u8>) -> Result<(), VaultError> {
    out.extend_from_slice(&cred.id().to_be_bytes());
    out.extend_from_slice(&cred.updated_at().to_be_bytes());

    let (fields, n) = entry_fields(cred);
    for (_, bytes) in &fields[..n] {
        if bytes.len() > MAX_FIELD_LEN {
            return Err(VaultError::FieldTooLarge { len: bytes.len(), max: MAX_FIELD_LEN });
        }
    }

    // n is always <= 5 here, so the u8 cast below never truncates.
    out.push(n as u8);
    for (tag, bytes) in &fields[..n] {
        out.push(*tag);
        out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(bytes);
    }
    Ok(())
}

/// Parses a `VLT1` blob produced by [`serialize`]. `data` is untrusted —
/// every multi-byte read is bounds-checked and every declared count is
/// capped before it can drive an allocation.
pub fn deserialize(data: &[u8]) -> Result<Vault, VaultError> {
    if data.len() > MAX_BLOB_LEN {
        return Err(VaultError::BlobTooLarge { len: data.len(), max: MAX_BLOB_LEN });
    }

    let mut r = ByteReader::new(data);

    let magic = r.read_bytes(4)?;
    if magic != VAULT_MAGIC {
        return Err(VaultError::BadMagic);
    }

    let vault_ver = r.read_u16_be()?;
    if vault_ver == 0 || vault_ver > VAULT_VERSION {
        return Err(VaultError::UnsupportedVersion { found: vault_ver, max: VAULT_VERSION });
    }

    let entry_count = r.read_u32_be()?;
    if entry_count > MAX_ENTRIES {
        return Err(VaultError::TooManyEntries { declared: entry_count, max: MAX_ENTRIES });
    }

    let mut vault = Vault::new();
    for _ in 0..entry_count {
        let cred = decode_entry(&mut r)?;
        vault.insert_decoded(cred)?;
    }

    Ok(vault)
}

fn decode_entry(r: &mut ByteReader<'_>) -> Result<Credential, VaultError> {
    let id = r.read_u64_be()?;
    let updated_at = r.read_i64_be()?;
    let field_count = r.read_u8()?;

    // Every decoded field is held in `Zeroizing` until the entry is
    // complete, so a failure partway through (duplicate tag, missing
    // field, truncation, bad UTF-8 in a later field) wipes whatever was
    // already decoded instead of freeing it in the clear.
    let mut service: Option<Zeroizing<String>> = None;
    let mut username: Option<Zeroizing<String>> = None;
    let mut password: Option<Zeroizing<String>> = None;
    let mut url: Option<Zeroizing<String>> = None;
    let mut notes: Option<Zeroizing<String>> = None;

    for _ in 0..field_count {
        let tag = r.read_u8()?;
        let len = r.read_u16_be()? as usize;
        if len > MAX_FIELD_LEN {
            return Err(VaultError::FieldTooLarge { len, max: MAX_FIELD_LEN });
        }
        let bytes = r.read_bytes(len)?;

        let slot = match tag {
            TAG_SERVICE => &mut service,
            TAG_USERNAME => &mut username,
            TAG_PASSWORD => &mut password,
            TAG_NOTES => &mut notes,
            TAG_URL => &mut url,
            // Unknown tag: the bytes were already consumed by read_bytes
            // above, so simply not storing them is "skip it" per spec.
            _ => continue,
        };
        if slot.is_some() {
            return Err(VaultError::DuplicateField(tag));
        }
        // Validate in place first: on invalid UTF-8 nothing is copied.
        let text = std::str::from_utf8(bytes).map_err(|_| VaultError::InvalidUtf8)?;
        *slot = Some(Zeroizing::new(String::from(text)));
    }

    let service = service.ok_or(VaultError::MissingField("service"))?;
    let username = username.ok_or(VaultError::MissingField("username"))?;
    let password = password.ok_or(VaultError::MissingField("password"))?;
    if service.is_empty() {
        return Err(VaultError::EmptyService);
    }

    // Move each String out of its wrapper without copying; `from_parts`
    // re-wraps password and notes in `Zeroizing` on the `Credential`.
    Ok(Credential::from_parts(
        id,
        take_string(service),
        take_string(username),
        take_string(password),
        url.map(take_string),
        notes.map(take_string),
        updated_at,
    ))
}

fn take_string(mut s: Zeroizing<String>) -> String {
    std::mem::take(&mut *s)
}

/// A minimal bounds-checked cursor over an untrusted byte slice. Every
/// method returns `Err(VaultError::Truncated(..))` instead of panicking
/// when asked to read past the end.
struct ByteReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ByteReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], VaultError> {
        let end = self.pos.checked_add(n).ok_or(VaultError::Truncated("length overflow"))?;
        if end > self.data.len() {
            return Err(VaultError::Truncated("unexpected end of vault data"));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, VaultError> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_u16_be(&mut self) -> Result<u16, VaultError> {
        let b = self.read_bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn read_u32_be(&mut self) -> Result<u32, VaultError> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64_be(&mut self) -> Result<u64, VaultError> {
        let b = self.read_bytes(8)?;
        Ok(u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }

    fn read_i64_be(&mut self) -> Result<i64, VaultError> {
        let b = self.read_bytes(8)?;
        Ok(i64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }
}
