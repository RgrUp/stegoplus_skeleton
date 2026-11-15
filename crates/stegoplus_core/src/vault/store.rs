use std::collections::BTreeMap;

use rand::{CryptoRng, Rng, RngCore};

use super::credential::{now_unix, Credential, CredentialSummary, CredentialUpdate};
use super::errors::VaultError;
use super::MAX_ENTRIES;

/// An in-memory collection of [`Credential`]s, keyed by a randomly
/// assigned, stable `u64` id.
///
/// Entries are stored in a [`BTreeMap`] (ordered by id) rather than a
/// `HashMap` so that iterating entries — which [`super::codec::serialize`]
/// does — produces a deterministic byte order run to run, independent of
/// hash-seed randomization. This has no bearing on security; it only
/// makes serialized output reproducible for the same vault contents.
#[derive(Debug, Default)]
pub struct Vault {
    entries: BTreeMap<u64, Credential>,
}

impl Vault {
    /// Creates an empty vault.
    pub fn new() -> Self {
        Self { entries: BTreeMap::new() }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Adds a credential, generating a fresh id via the OS-backed CSPRNG.
    ///
    /// `service` must be non-empty (it's what the entry is found/searched
    /// by); no other field is validated — in particular, `password` is
    /// stored exactly as given, with no complexity rules applied, so a
    /// generator-produced password (or an imported one) is never silently
    /// altered.
    pub fn add_credential(
        &mut self,
        service: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<String>,
        url: Option<String>,
        notes: Option<String>,
    ) -> Result<u64, VaultError> {
        self.add_credential_with_rng(service, username, password, url, notes, &mut rand::thread_rng())
    }

    /// Same as [`Self::add_credential`], but with the RNG supplied by the
    /// caller — used by tests that need deterministic ids.
    pub fn add_credential_with_rng<R: RngCore + CryptoRng>(
        &mut self,
        service: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<String>,
        url: Option<String>,
        notes: Option<String>,
        rng: &mut R,
    ) -> Result<u64, VaultError> {
        let service = service.into();
        if service.is_empty() {
            return Err(VaultError::EmptyService);
        }
        if self.entries.len() >= MAX_ENTRIES as usize {
            return Err(VaultError::TooManyEntries {
                declared: self.entries.len() as u32 + 1,
                max: MAX_ENTRIES,
            });
        }

        let id = self.fresh_id(rng);
        let cred = Credential::from_parts(id, service, username.into(), password.into(), url, notes, now_unix());
        self.entries.insert(id, cred);
        Ok(id)
    }

    fn fresh_id<R: RngCore + CryptoRng>(&self, rng: &mut R) -> u64 {
        loop {
            let candidate: u64 = rng.gen();
            if !self.entries.contains_key(&candidate) {
                return candidate;
            }
        }
    }

    /// Retrieves a credential by id, including its password. Prefer
    /// [`Self::list`]/[`Self::search`] when the password isn't needed.
    pub fn get(&self, id: u64) -> Result<&Credential, VaultError> {
        self.entries.get(&id).ok_or(VaultError::NotFound(id))
    }

    /// Applies a partial update to an existing credential, preserving its
    /// id. Returns [`VaultError::NotFound`] if `id` doesn't exist.
    pub fn update_credential(&mut self, id: u64, update: CredentialUpdate) -> Result<(), VaultError> {
        let cred = self.entries.get_mut(&id).ok_or(VaultError::NotFound(id))?;
        cred.apply_update(update)
    }

    /// Removes a credential by id. Does not hand the deleted credential
    /// (or its password) back to the caller.
    pub fn delete_credential(&mut self, id: u64) -> Result<(), VaultError> {
        self.entries.remove(&id).map(|_| ()).ok_or(VaultError::NotFound(id))
    }

    /// Lists every credential as a password/notes-free summary, ordered
    /// by id.
    pub fn list(&self) -> Vec<CredentialSummary> {
        self.entries.values().map(CredentialSummary::from).collect()
    }

    /// Case-insensitive substring search over `service`, `username`, and
    /// `url`. Never searches (or returns) `password` or `notes`.
    pub fn search(&self, query: &str) -> Vec<CredentialSummary> {
        let needle = query.to_lowercase();
        self.entries
            .values()
            .filter(|c| {
                c.service().to_lowercase().contains(&needle)
                    || c.username().to_lowercase().contains(&needle)
                    || c.url().map(|u| u.to_lowercase().contains(&needle)).unwrap_or(false)
            })
            .map(CredentialSummary::from)
            .collect()
    }

    /// Full entries in id order — crate-internal only; the TLV encoder
    /// uses this. Deliberately not exposed publicly, so the only ways to
    /// read a password from outside this module are [`Self::get`] (one
    /// entry, explicit by id) rather than a bulk iterator.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &Credential> {
        self.entries.values()
    }

    /// Inserts an already-constructed credential (used while decoding a
    /// serialized vault), rejecting a second entry that reuses an id
    /// already present.
    pub(crate) fn insert_decoded(&mut self, cred: Credential) -> Result<(), VaultError> {
        let id = cred.id();
        if self.entries.contains_key(&id) {
            return Err(VaultError::DuplicateIdInBlob(id));
        }
        self.entries.insert(id, cred);
        Ok(())
    }
}
