use std::fmt;

/// Errors produced while planning, validating, or extracting a bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleError {
    InvalidManifest(String),
    InvalidPath(String),
    InvalidBlock(String),
    Compression(String),
    Decompression(String),
    Io(String),
    Integrity(String),
    TooLarge(String),
}

impl fmt::Display for BundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidManifest(message) => write!(f, "invalid bundle manifest: {message}"),
            Self::InvalidPath(message) => write!(f, "invalid bundle path: {message}"),
            Self::InvalidBlock(message) => write!(f, "invalid bundle block: {message}"),
            Self::Compression(message) => write!(f, "bundle compression failed: {message}"),
            Self::Decompression(message) => write!(f, "bundle decompression failed: {message}"),
            Self::Io(message) => write!(f, "bundle I/O failed: {message}"),
            Self::Integrity(message) => write!(f, "bundle integrity check failed: {message}"),
            Self::TooLarge(message) => write!(f, "bundle is too large: {message}"),
        }
    }
}

impl std::error::Error for BundleError {}

impl From<std::io::Error> for BundleError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.to_string())
    }
}
