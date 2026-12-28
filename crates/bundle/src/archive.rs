use crate::error::BundleError;
use crate::manifest::{
    BundleManifest, CompressionKind, MAX_BLOCK_UNCOMPRESSED_SIZE, validate_manifest,
};
use mitsuzo_core::Blake3Hasher;
use std::io::Read;

/// Default Zstd compression level used for compressible solid blocks.
pub const ZSTD_LEVEL: i32 = 3;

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

fn empty_hash() -> Result<[u8; 32], BundleError> {
    mitsuzo_core::blake3_digest(b"").map_err(BundleError::Integrity)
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

/// Incremental archive extractor. Feed decrypted archive bytes at any
/// boundary; it buffers at most one compressed block, decompresses at most one
/// 8 MiB solid block at a time, and verifies file and archive hashes.
pub struct ArchiveExtractor<'m> {
    manifest: &'m BundleManifest,
    verify_all: bool,
    selected_index: Option<usize>,
    selected_blocks: Vec<bool>,
    by_block: Vec<Vec<(u32, usize, u64, u32)>>,
    block_index: usize,
    block_remaining: usize,
    compressed: Vec<u8>,
    archive_hasher: Blake3Hasher,
    active_hasher: Option<Blake3Hasher>,
    active_file: usize,
    verified: Vec<bool>,
    bytes_processed: u64,
    empty_digest: [u8; 32],
    finished: bool,
}

impl<'m> ArchiveExtractor<'m> {
    pub fn new(manifest: &'m BundleManifest, only_file: Option<&str>) -> Result<Self, BundleError> {
        validate_manifest(manifest)?;
        let selected_index = match only_file {
            Some(path) => Some(
                manifest
                    .files
                    .iter()
                    .position(|file| file.path == path)
                    .ok_or_else(|| {
                        BundleError::InvalidPath(format!("file {path} is not in bundle"))
                    })?,
            ),
            None => None,
        };
        let verify_all = selected_index.is_none();
        let mut by_block: Vec<Vec<(u32, usize, u64, u32)>> =
            vec![Vec::new(); manifest.blocks.len()];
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
        let mut selected_blocks = vec![false; manifest.blocks.len()];
        if let Some(selected) = selected_index {
            for extent in &manifest.files[selected].extents {
                if let Some(slot) = selected_blocks.get_mut(extent.block_index as usize) {
                    *slot = true;
                }
            }
        }
        let empty_digest = empty_hash()?;
        let mut verified = vec![false; manifest.files.len()];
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
        let block_remaining = manifest
            .blocks
            .first()
            .map_or(0, |block| block.compressed_size as usize);
        Ok(Self {
            manifest,
            verify_all,
            selected_index,
            selected_blocks,
            by_block,
            block_index: 0,
            block_remaining,
            compressed: Vec::with_capacity(block_remaining.min(8 * 1024 * 1024)),
            archive_hasher: Blake3Hasher::new(),
            active_hasher: None,
            active_file: 0,
            verified,
            bytes_processed: 0,
            empty_digest,
            finished: false,
        })
    }

    pub fn feed<F>(&mut self, archive_bytes: &[u8], on_chunk: &mut F) -> Result<(), BundleError>
    where
        F: FnMut(ExtractedChunk<'_>) -> Result<(), BundleError>,
    {
        if self.finished {
            return Err(BundleError::InvalidManifest(
                "archive extractor is already finished".to_string(),
            ));
        }
        if !archive_bytes.is_empty() {
            self.archive_hasher
                .absorb(archive_bytes)
                .map_err(|error| BundleError::Integrity(error.to_string()))?;
            self.bytes_processed = self
                .bytes_processed
                .checked_add(archive_bytes.len() as u64)
                .ok_or_else(|| BundleError::TooLarge("archive byte count overflow".to_string()))?;
        }
        let mut remaining = archive_bytes;
        while !remaining.is_empty() {
            if self.block_index >= self.manifest.blocks.len() {
                return Err(BundleError::InvalidBlock(
                    "archive contains trailing bytes".to_string(),
                ));
            }
            let take = self.block_remaining.min(remaining.len());
            self.compressed.extend_from_slice(&remaining[..take]);
            remaining = &remaining[take..];
            self.block_remaining -= take;
            if self.block_remaining == 0 {
                self.process_block(on_chunk)?;
                self.block_index += 1;
                self.block_remaining = self
                    .manifest
                    .blocks
                    .get(self.block_index)
                    .map_or(0, |block| block.compressed_size as usize);
            }
        }
        Ok(())
    }

    fn process_block<F>(&mut self, on_chunk: &mut F) -> Result<(), BundleError>
    where
        F: FnMut(ExtractedChunk<'_>) -> Result<(), BundleError>,
    {
        let block_index = self.block_index;
        let block = &self.manifest.blocks[block_index];
        let needs_block = self.verify_all || self.selected_blocks[block_index];
        let compressed = std::mem::take(&mut self.compressed);
        let result = (|| -> Result<(), BundleError> {
            if !needs_block {
                return Ok(());
            }
            let raw = decompress_block(&compressed, block.compression, block.uncompressed_size)?;
            let extents = std::mem::take(&mut self.by_block[block_index]);
            for (block_offset, file_index, file_offset, length) in extents {
                if let Some(selected) = self.selected_index
                    && file_index != selected
                {
                    continue;
                }
                let start = block_offset as usize;
                let end = start + length as usize;
                let slice = raw.get(start..end).ok_or_else(|| {
                    BundleError::InvalidBlock("extent exceeds decompressed block".to_string())
                })?;
                if self.active_hasher.is_none() || self.active_file != file_index {
                    if self.active_hasher.is_some() {
                        let digest = finish_hash(&mut self.active_hasher)?;
                        if self.manifest.files[self.active_file].hash != digest {
                            return Err(BundleError::Integrity(format!(
                                "file {} hash mismatch",
                                self.manifest.files[self.active_file].path
                            )));
                        }
                        self.verified[self.active_file] = true;
                    }
                    if self.verify_all {
                        for skipped in 0..file_index {
                            if !self.verified[skipped] {
                                return Err(BundleError::InvalidManifest(format!(
                                    "file {} is missing from the archive",
                                    self.manifest.files[skipped].path
                                )));
                            }
                        }
                    }
                    self.active_file = file_index;
                    self.active_hasher = Some(Blake3Hasher::new());
                }
                self.active_hasher
                    .as_mut()
                    .expect("active hasher exists")
                    .absorb(slice)
                    .map_err(|error| BundleError::Integrity(error.to_string()))?;
                on_chunk(ExtractedChunk {
                    file_index,
                    file_offset,
                    data: slice,
                })?;
            }
            Ok(())
        })();
        if result.is_ok() {
            self.compressed = compressed;
            self.compressed.clear();
        }
        result
    }

    pub fn finish(mut self) -> Result<ExtractionSummary, BundleError> {
        if self.finished {
            return Err(BundleError::InvalidManifest(
                "archive extractor is already finished".to_string(),
            ));
        }
        if self.block_index != self.manifest.blocks.len()
            || self.block_remaining != 0
            || !self.compressed.is_empty()
        {
            return Err(BundleError::Io("archive stream is truncated".to_string()));
        }
        if self.active_hasher.is_some() {
            let digest = finish_hash(&mut self.active_hasher)?;
            if self.verify_all || self.selected_index == Some(self.active_file) {
                if self.manifest.files[self.active_file].hash != digest {
                    return Err(BundleError::Integrity(format!(
                        "file {} hash mismatch",
                        self.manifest.files[self.active_file].path
                    )));
                }
                self.verified[self.active_file] = true;
            }
        }
        if self.verify_all {
            for (index, file) in self.manifest.files.iter().enumerate() {
                if !self.verified[index] {
                    if file.size != 0 {
                        return Err(BundleError::Integrity(format!(
                            "file {} was not verified",
                            file.path
                        )));
                    }
                    if file.hash != self.empty_digest {
                        return Err(BundleError::Integrity(format!(
                            "empty file {} hash mismatch",
                            file.path
                        )));
                    }
                    self.verified[index] = true;
                }
            }
        } else if let Some(selected) = self.selected_index
            && !self.verified[selected]
        {
            return Err(BundleError::Integrity(format!(
                "file {} was not verified",
                self.manifest.files[selected].path
            )));
        }
        let mut archive_hash = [0u8; 32];
        self.archive_hasher
            .squeeze(&mut archive_hash)
            .map_err(|error| BundleError::Integrity(error.to_string()))?;
        self.finished = true;
        let files_verified = if self.verify_all {
            self.manifest.files.len()
        } else {
            usize::from(self.selected_index.is_some())
        };
        Ok(ExtractionSummary {
            archive_hash,
            files_verified,
            bytes_processed: self.bytes_processed,
        })
    }
}

/// Stream-extract a validated manifest from a plaintext archive reader.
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
    let mut extractor = ArchiveExtractor::new(manifest, only_file)?;
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        extractor.feed(&buffer[..read], &mut on_chunk)?;
    }
    extractor.finish()
}

/// Verify a complete archive stream and every file hash without delivering
/// plaintext chunks.
pub fn verify_archive_stream<R: Read>(
    manifest: &BundleManifest,
    reader: R,
) -> Result<ExtractionSummary, BundleError> {
    extract_archive_stream(manifest, reader, None, |_| Ok(()))
}
