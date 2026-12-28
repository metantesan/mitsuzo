use crate::error::BundleError;
use crate::manifest::{
    BundleManifest, CompressionKind, MAX_BLOCK_UNCOMPRESSED_SIZE, validate_manifest,
};
use mitsuzo_core::Blake3Hasher;

/// Default Zstd compression level used for compressible solid blocks.
pub const ZSTD_LEVEL: i32 = 3;
use std::io::Read;

/// Compress one solid block according to its manifest policy.
pub fn compress_block(
    raw: &[u8],
    compression: CompressionKind,
    expected_uncompressed_size: u32,
) -> Result<Vec<u8>, BundleError> {
    if raw.len() != expected_uncompressed_size as usize
        || raw.is_empty()
        || raw.len() > MAX_BLOCK_UNCOMPRESSED_SIZE
    {
        return Err(BundleError::InvalidBlock(
            "block uncompressed size does not match manifest".to_string(),
        ));
    }
    match compression {
        CompressionKind::None => Ok(raw.to_vec()),
        CompressionKind::Zstd => {
            let mut compressor = zstd::bulk::Compressor::new(ZSTD_LEVEL)
                .map_err(|error| BundleError::Compression(error.to_string()))?;
            let compressed = compressor
                .compress(raw)
                .map_err(|error| BundleError::Compression(error.to_string()))?;
            u32::try_from(compressed.len())
                .map_err(|_| BundleError::Compression("compressed block too large".to_string()))?;
            Ok(compressed)
        }
    }
}

/// Decompress one solid block with a strict output bound and exact-size check.
pub fn decompress_block(
    compressed: &[u8],
    compression: CompressionKind,
    expected_uncompressed_size: u32,
) -> Result<Vec<u8>, BundleError> {
    if expected_uncompressed_size == 0
        || expected_uncompressed_size as usize > MAX_BLOCK_UNCOMPRESSED_SIZE
        || compressed.is_empty()
    {
        return Err(BundleError::InvalidBlock(
            "invalid block decompression bounds".to_string(),
        ));
    }
    let expected = expected_uncompressed_size as usize;
    match compression {
        CompressionKind::None => {
            if compressed.len() != expected {
                return Err(BundleError::Decompression(
                    "uncompressed block length mismatch".to_string(),
                ));
            }
            Ok(compressed.to_vec())
        }
        CompressionKind::Zstd => {
            let mut decompressor = zstd::bulk::Decompressor::new()
                .map_err(|error| BundleError::Decompression(error.to_string()))?;
            // `decompress` caps its allocation at `expected` and errors if the
            // frame expands beyond the authenticated manifest bound.
            let output = decompressor
                .decompress(compressed, expected)
                .map_err(|error| BundleError::Decompression(error.to_string()))?;
            if output.len() != expected {
                return Err(BundleError::Decompression(
                    "decompressed block length mismatch".to_string(),
                ));
            }
            Ok(output)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractionSummary {
    pub archive_hash: [u8; 32],
    pub files_verified: usize,
    pub bytes_processed: u64,
}

/// One validated slice of a file, delivered in increasing file-offset order
/// for each file and in manifest file order across the archive.
pub struct ExtractedChunk<'a> {
    pub file_index: usize,
    pub file_offset: u64,
    pub data: &'a [u8],
}

fn finish_hash(hasher: &mut Option<Blake3Hasher>) -> Result<[u8; 32], BundleError> {
    let mut digest = [0u8; 32];
    match hasher.take() {
        Some(mut hasher) => {
            hasher
                .squeeze(&mut digest)
                .map_err(|error| BundleError::Integrity(error.to_string()))?;
            Ok(digest)
        }
        None => Err(BundleError::Integrity(
            "missing file hash state".to_string(),
        )),
    }
}

fn empty_hash() -> Result<[u8; 32], BundleError> {
    mitsuzo_core::blake3_digest(b"").map_err(BundleError::Integrity)
}

/// Stream-extract a validated manifest from a plaintext archive reader.
///
/// `only_file` restricts delivered chunks to one path; other blocks are still
/// authenticated into the archive hash but are not decompressed. Bounded
/// memory: at most one 8 MiB solid block is decompressed at a time.
pub fn extract_archive_stream<R, F>(
    manifest: &BundleManifest,
    mut reader: R,
    only_file: Option<&str>,
    mut on_chunk: F,
) -> Result<ExtractionSummary, BundleError>
where
    R: Read,
    F: FnMut(ExtractedChunk<'_>) -> Result<(), BundleError>,
{
    validate_manifest(manifest)?;
    let selected_index = match only_file {
        Some(path) => {
            let index = manifest
                .files
                .iter()
                .position(|file| file.path == path)
                .ok_or_else(|| BundleError::InvalidPath(format!("file {path} is not in bundle")))?;
            Some(index)
        }
        None => None,
    };

    // Extents grouped by block, sorted by block offset (validated already).
    let mut by_block: Vec<Vec<(u32, usize, u64, u32)>> = vec![Vec::new(); manifest.blocks.len()];
    for (file_index, file) in manifest.files.iter().enumerate() {
        for extent in &file.extents {
            by_block[extent.block_index as usize].push((
                extent.block_offset,
                file_index,
                extent.file_offset,
                extent.length,
            ));
        }
    }
    for extents in &mut by_block {
        extents.sort_unstable_by_key(|(offset, _, _, _)| *offset);
    }

    let mut archive_hasher = Blake3Hasher::new();
    let mut active_hasher: Option<Blake3Hasher> = None;
    let mut active_file = 0usize;
    let mut verified = vec![false; manifest.files.len()];
    let mut bytes_processed = 0u64;
    let empty_digest = empty_hash()?;

    let verify_all = selected_index.is_none();
    for (index, file) in manifest.files.iter().enumerate() {
        if !verify_all && selected_index != Some(index) {
            continue;
        }
        if file.size == 0 {
            if file.hash != empty_digest {
                return Err(BundleError::Integrity(format!(
                    "empty file {} hash mismatch",
                    file.path
                )));
            }
            verified[index] = true;
        }
    }

    for (block_index, block) in manifest.blocks.iter().enumerate() {
        let mut compressed = vec![0u8; block.compressed_size as usize];
        reader.read_exact(&mut compressed).map_err(|error| {
            BundleError::Io(format!("block {block_index} read failed: {error}"))
        })?;
        archive_hasher
            .absorb(&compressed)
            .map_err(|error| BundleError::Integrity(error.to_string()))?;
        bytes_processed = bytes_processed
            .checked_add(compressed.len() as u64)
            .ok_or_else(|| BundleError::TooLarge("archive byte count overflow".to_string()))?;

        let needs_block = verify_all
            || selected_index.is_some_and(|selected| {
                manifest.files[selected]
                    .extents
                    .iter()
                    .any(|extent| extent.block_index as usize == block_index)
            });
        if !needs_block {
            continue;
        }
        let raw = decompress_block(&compressed, block.compression, block.uncompressed_size)?;
        for (block_offset, file_index, file_offset, length) in &by_block[block_index] {
            if let Some(selected) = selected_index
                && *file_index != selected
            {
                continue;
            }
            let start = *block_offset as usize;
            let end = start + *length as usize;
            let slice = raw.get(start..end).ok_or_else(|| {
                BundleError::InvalidBlock("extent exceeds decompressed block".to_string())
            })?;
            if active_hasher.is_none() || active_file != *file_index {
                if active_hasher.is_some() {
                    let digest = finish_hash(&mut active_hasher)?;
                    if manifest.files[active_file].hash != digest {
                        return Err(BundleError::Integrity(format!(
                            "file {} hash mismatch",
                            manifest.files[active_file].path
                        )));
                    }
                    verified[active_file] = true;
                }
                if verify_all {
                    for skipped in 0..*file_index {
                        if !verified[skipped] {
                            return Err(BundleError::InvalidManifest(format!(
                                "file {} is missing from the archive",
                                manifest.files[skipped].path
                            )));
                        }
                    }
                }
                active_file = *file_index;
                active_hasher = Some(Blake3Hasher::new());
            }
            active_hasher
                .as_mut()
                .expect("active hasher exists")
                .absorb(slice)
                .map_err(|error| BundleError::Integrity(error.to_string()))?;
            on_chunk(ExtractedChunk {
                file_index: *file_index,
                file_offset: *file_offset,
                data: slice,
            })?;
        }
    }

    if active_hasher.is_some() {
        let digest = finish_hash(&mut active_hasher)?;
        if verify_all || selected_index == Some(active_file) {
            if manifest.files[active_file].hash != digest {
                return Err(BundleError::Integrity(format!(
                    "file {} hash mismatch",
                    manifest.files[active_file].path
                )));
            }
            verified[active_file] = true;
        }
    }
    if verify_all {
        for (index, file) in manifest.files.iter().enumerate() {
            if !verified[index] {
                return Err(BundleError::Integrity(format!(
                    "file {} was not verified",
                    file.path
                )));
            }
        }
    } else if let Some(selected) = selected_index
        && !verified[selected]
    {
        return Err(BundleError::Integrity(format!(
            "file {} was not verified",
            manifest.files[selected].path
        )));
    }

    let mut archive_hash = [0u8; 32];
    archive_hasher
        .squeeze(&mut archive_hash)
        .map_err(|error| BundleError::Integrity(error.to_string()))?;
    let files_verified = if verify_all { manifest.files.len() } else { 1 };
    let verified_count = verified.iter().filter(|value| **value).count();
    Ok(ExtractionSummary {
        archive_hash,
        files_verified: verified_count.max(if selected_index.is_some() {
            files_verified.min(verified_count)
        } else {
            0
        }),
        bytes_processed,
    })
}

/// Verify a complete archive stream and every file hash without delivering
/// plaintext chunks.
pub fn verify_archive_stream<R: Read>(
    manifest: &BundleManifest,
    reader: R,
) -> Result<ExtractionSummary, BundleError> {
    extract_archive_stream(manifest, reader, None, |_| Ok(()))
}
