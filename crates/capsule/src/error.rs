use std::fmt;

/// Errors produced while creating, parsing, authenticating, or migrating
/// capsules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapsuleError {
    Io(String),
    InvalidMagic,
    UnsupportedVersion(u16),
    UnsupportedFlags(u16),
    InvalidHeader(String),
    InvalidDescriptor(String),
    InvalidMetadata(String),
    UnsupportedScheme(u16),
    UnsupportedExtension(u16),
    InvalidKeySlot(String),
    InvalidRecipient(String),
    InvalidHint(String),
    UnsupportedKeyringVersion(u16),
    InvalidKeyring(String),
    AuthenticationFailed,
    MissingCredentials,
    WrongCredentials,
    InvalidCommitment,
    Integrity(String),
    Runtime(String),
}

impl fmt::Display for CapsuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(message) => write!(f, "capsule I/O error: {message}"),
            Self::InvalidMagic => write!(f, "not a Mitsuzo capsule (invalid magic)"),
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported capsule format version {version}")
            }
            Self::UnsupportedFlags(flags) => write!(f, "unsupported capsule flags {flags:#x}"),
            Self::InvalidHeader(message) => write!(f, "invalid capsule header: {message}"),
            Self::InvalidDescriptor(message) => {
                write!(f, "invalid capsule content descriptor: {message}")
            }
            Self::InvalidMetadata(message) => write!(f, "invalid capsule metadata: {message}"),
            Self::UnsupportedScheme(scheme) => {
                write!(f, "unsupported capsule key protection scheme {scheme}")
            }
            Self::UnsupportedExtension(extension) => {
                write!(
                    f,
                    "unsupported security-critical capsule extension {extension}"
                )
            }
            Self::InvalidKeySlot(message) => write!(f, "invalid capsule key slot: {message}"),
            Self::InvalidRecipient(message) => write!(f, "invalid recipient public key: {message}"),
            Self::InvalidHint(message) => write!(f, "invalid capsule hint: {message}"),
            Self::UnsupportedKeyringVersion(version) => {
                write!(f, "unsupported capsule keyring version {version}")
            }
            Self::InvalidKeyring(message) => write!(f, "invalid capsule keyring: {message}"),
            Self::AuthenticationFailed => {
                write!(f, "capsule keyring authentication failed")
            }
            Self::MissingCredentials => write!(f, "no credentials were supplied"),
            Self::WrongCredentials => {
                write!(f, "credentials did not unlock any capsule key slot")
            }
            Self::InvalidCommitment => write!(f, "invalid capsule final commitment"),
            Self::Integrity(message) => write!(f, "capsule integrity error: {message}"),
            Self::Runtime(message) => write!(f, "capsule runtime error: {message}"),
        }
    }
}

impl std::error::Error for CapsuleError {}

impl From<std::io::Error> for CapsuleError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

impl From<mitsuzo_bundle::BundleError> for CapsuleError {
    fn from(error: mitsuzo_bundle::BundleError) -> Self {
        Self::Integrity(error.to_string())
    }
}
