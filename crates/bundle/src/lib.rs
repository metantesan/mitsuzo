//! Platform-independent encrypted-bundle layout, framing, and compression.
//!
//! The bundle layer never performs networking and does not own the paste
//! protocol. Callers encrypt the manifest with `mitsuzo-core` metadata
//! encryption and encrypt the archive stream with the content cipher.

mod archive;
mod error;
mod manifest;
mod plan;

pub use archive::{
    ArchiveExtractor, ExtractedChunk, ExtractionSummary, ZSTD_LEVEL, compress_block,
    decompress_block, extract_archive_stream, verify_archive_stream,
};
pub use error::BundleError;
pub use manifest::{
    BUNDLE_FORMAT_VERSION, BundleBlock, BundleFile, BundleKind, BundleManifest, CompressionKind,
    FileExtent, MAX_BLOCK_UNCOMPRESSED_SIZE, MAX_BUNDLE_ENTRIES, MAX_CONTENT_TYPE_LEN,
    MAX_PATH_LEN, SOLID_BLOCK_SIZE, decode_manifest, encode_manifest, new_file_hasher,
    should_compress_path, validate_manifest, validate_path,
};
pub use plan::{BlockPlan, BlockSegment, BundleInputFile, BundlePlan};
