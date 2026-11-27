use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

use super::errors::VaultError;

/// A single stored credential.
///
/// `password` (and, when present, `notes`) are kept in a [`Zeroizing`]
/// buffer so the backing memory is overwritten when the field is replaced
/// or the `Credential` is dropped — see the module-level memory-handling
/// note in [`crate::vault`] for what this does and doesn't protect
/// against.
///
/// Fields are private; construct via [`crate::vault::Vault::add_credential`]
/// and read via the accessor methods below, which exist specifically so
/// callers can't accidentally print or log a secret field by destructuring.
pub struct Credential {
    id: u64,
    service: String,
    username: String,
    password: Zeroizing<String>,
    url: Option<String>,
    notes: Option<Zeroizing<String>>,
    updated_at: i64,
}

impl Credential {
    pub(crate) fn from_parts(
        id: u64,
        service: String,
        username: String,
        password: String,
        url: Option<String>,
        notes: Option<String>,
        updated_at: i64,
    ) -> Self {
        Self {
            id,
            service,
            username,
            password: Zeroizing::new(password),
            url,
            notes: notes.map(Zeroizing::new),
            updated_at,
        }
    }

    /// Applies a partial update in place and refreshes `updated_at`.
    /// The credential's `id` never changes.
    pub(crate) fn apply_update(&mut self, mut update: CredentialUpdate) -> Result<(), VaultError> {
        // Fields are `take`n (moved, not copied) because `CredentialUpdate`
        // wipes whatever it still holds when dropped, including when this
        // function returns early with an error.
        if let Some(service) = update.service.take() {
            if service.is_empty() {
                return Err(VaultError::EmptyService);
            }
            self.service = service;
        }
        if let Some(username) = update.username.take() {
            self.username = username;
        }
        if let Some(password) = update.password.take() {
            self.password = Zeroizing::new(password);
        }
        if let Some(url) = update.url.take() {
            self.url = url;
        }
        if let Some(notes) = update.notes.take() {
            self.notes = notes.map(Zeroizing::new);
        }
        self.updated_at = now_unix();
        Ok(())
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn service(&self) -> &str {
        &self.service
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn password(&self) -> &str {
        self.password.as_str()
    }

    pub fn url(&self) -> Option<&str> {
        self.url.as_deref()
    }

    pub fn notes(&self) -> Option<&str> {
        self.notes.as_ref().map(|z| z.as_str())
    }

    pub fn updated_at(&self) -> i64 {
        self.updated_at
    }
}

/// Manual `Debug` so a stray `{:?}` (log line, panic message, test
/// failure output) can never print a password or note. Only presence of
/// `notes` is shown, never its content.
impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credential")
            .field("id", &self.id)
            .field("service", &self.service)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("url", &self.url)
            .field("notes", &self.notes.as_ref().map(|_| "<redacted>"))
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Structural equality used by tests (e.g. round-trip checks). Compares
/// secret fields by value, not by identity/representation.
impl PartialEq for Credential {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
            && self.service == other.service
            && self.username == other.username
            && self.password.as_str() == other.password.as_str()
            && self.url == other.url
            && self.notes() == other.notes()
            && self.updated_at == other.updated_at
    }
}

/// A listing/search-result view of a [`Credential`] that deliberately
/// omits `password` and `notes` — see "List credentials without exposing
/// password values unnecessarily" in the vault spec. Safe to log or
/// display in bulk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialSummary {
    pub id: u64,
    pub service: String,
    pub username: String,
    pub url: Option<String>,
    pub updated_at: i64,
}

impl From<&Credential> for CredentialSummary {
    fn from(c: &Credential) -> Self {
        Self {
            id: c.id,
            service: c.service.clone(),
            username: c.username.clone(),
            url: c.url.clone(),
            updated_at: c.updated_at,
        }
    }
}

/// A partial update for [`crate::vault::Vault::update_credential`].
///
/// Each `Option` field follows PATCH semantics: `None` means "leave this
/// field unchanged." For `service`/`username`/`password`, `Some(v)` means
/// "replace with `v`." For `url`/`notes`, the field is itself optional in
/// the credential, so a *nested* `Option` is needed to tell "leave
/// unchanged" (`None`) apart from "clear it" (`Some(None)`) and "set it"
/// (`Some(Some(v))`).
#[derive(Default, Clone)]
pub struct CredentialUpdate {
    pub service: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub url: Option<Option<String>>,
    pub notes: Option<Option<String>>,
}

impl CredentialUpdate {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn service(mut self, value: impl Into<String>) -> Self {
        self.service = Some(value.into());
        self
    }

    pub fn username(mut self, value: impl Into<String>) -> Self {
        self.username = Some(value.into());
        self
    }

    pub fn password(mut self, value: impl Into<String>) -> Self {
        self.password = Some(value.into());
        self
    }

    /// `None` clears the URL; `Some(v)` sets it.
    pub fn url(mut self, value: Option<String>) -> Self {
        self.url = Some(value);
        self
    }

    /// `None` clears the notes; `Some(v)` sets them.
    pub fn notes(mut self, value: Option<String>) -> Self {
        self.notes = Some(value);
        self
    }
}

/// Wipes any password/notes still held when an update is dropped without
/// being applied (e.g. rejected with [`VaultError::EmptyService`] or
/// [`VaultError::NotFound`], or simply discarded by the caller). Clones are
/// independent and are wiped when they drop.
impl Drop for CredentialUpdate {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.password.zeroize();
        if let Some(notes) = self.notes.as_mut() {
            notes.zeroize();
        }
    }
}

impl fmt::Debug for CredentialUpdate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialUpdate")
            .field("service", &self.service)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("url", &self.url)
            .field(
                "notes",
                &self.notes.as_ref().map(|inner| inner.as_ref().map(|_| "<redacted>")),
            )
            .finish()
    }
}

pub(crate) fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
