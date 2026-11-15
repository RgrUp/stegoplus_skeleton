use thiserror::Error;

/// Errors raised by vault CRUD operations and by TLV (de)serialization.
///
/// No variant carries secret field content (service/username/password/url/
/// notes text) — only structural information (ids, counts, tags, lengths)
/// — so these are safe to log or include in a `{}`/`{:?}` message.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum VaultError {
    #[error("no credential with id {0}")]
    NotFound(u64),

    #[error("service name must not be empty")]
    EmptyService,

    #[error("vault data does not start with the VLT1 magic bytes")]
    BadMagic,

    #[error("unsupported vault schema version {found} (highest supported is {max})")]
    UnsupportedVersion { found: u16, max: u16 },

    #[error("declared entry count {declared} exceeds the maximum of {max}")]
    TooManyEntries { declared: u32, max: u32 },

    #[error("vault data truncated while reading {0}")]
    Truncated(&'static str),

    #[error("entry is missing required field `{0}`")]
    MissingField(&'static str),

    #[error("entry contains field tag {0} more than once")]
    DuplicateField(u8),

    #[error("field value is not valid UTF-8")]
    InvalidUtf8,

    #[error("field value is {len} bytes, exceeding the maximum of {max}")]
    FieldTooLarge { len: usize, max: usize },

    #[error("serialized vault is {len} bytes, exceeding the maximum of {max}")]
    BlobTooLarge { len: usize, max: usize },

    #[error("decoded two entries sharing id {0}")]
    DuplicateIdInBlob(u64),
}
