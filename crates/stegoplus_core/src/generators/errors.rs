use thiserror::Error;

/// Errors raised when a password or passphrase generator is given
/// a configuration it cannot satisfy.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum GeneratorError {
    #[error("no character groups enabled: enable at least one of lowercase/uppercase/digits/symbols")]
    NoCharacterGroupsEnabled,

    #[error("password length {got} is too short to contain one character from each of the {min} enabled groups")]
    PasswordTooShort { min: usize, got: usize },

    #[error("word count must be at least 1, got {got}")]
    WordCountTooLow { got: usize },
}
