use crate::error::BundleError;
use mitsuzo_core::{Blake3Hasher, blake3_digest};
use std::collections::HashSet;

pub const BUNDLE_FORMAT_VERSION: u16 = 1;
/// Independent solid-block target before optional compression.
pub const SOLID_BLOCK_SIZE: usize = 8 * 1024 * 1024;
pub const MAX_BLOCK_UNCOMPRESSED_SIZE: usize = SOLID_BLOCK_SIZE;
pub const MAX_PATH_LEN: usize = 1024;
pub const MAX_COMPONENT_LEN: usize = 255;
pub const MAX_CONTENT_TYPE_LEN: usize = 255;
pub const MAX_BUNDLE_ENTRIES: usize = 100_000;

#[derive(bitcode::Encode, bitcode::Decode, Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleKind {
    Text,
    Files,
}

#[derive(bitcode::Encode, bitcode::Decode, Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionKind {
    None,
    Zstd,
}

/// A file entry with authenticated path, MIME type, size, BLAKE3 digest, and
/// extents into the solid-block archive.
#[derive(bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq, Eq)]
pub struct BundleFile {
    pub path: String,
    pub size: u64,
    pub hash: [u8; 32],
    pub content_type: String,
    pub extents: Vec<FileExtent>,
}

/// A contiguous slice inside one uncompressed solid block.
#[derive(bitcode::Encode, bitcode::Decode, Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileExtent {
    pub file_offset: u64,
    pub block_index: u32,
    pub block_offset: u32,
    pub length: u32,
}

#[derive(bitcode::Encode, bitcode::Decode, Debug, Clone, Copy, PartialEq, Eq)]
pub struct BundleBlock {
    pub index: u32,
    pub compression: CompressionKind,
    /// Exact uncompressed size of the solid block (<= 8 MiB).
    pub uncompressed_size: u32,
    /// Exact compressed size stored in the archive stream.
    pub compressed_size: u32,
}

#[derive(bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq, Eq)]
pub struct BundleManifest {
    pub version: u16,
    pub kind: BundleKind,
    pub directories: Vec<String>,
    pub files: Vec<BundleFile>,
    pub blocks: Vec<BundleBlock>,
    /// Sum of all file sizes (uncompressed payload).
    pub total_uncompressed_size: u64,
    /// Sum of all block compressed sizes (archive stream length).
    pub archive_size: u64,
}

pub fn encode_manifest(manifest: &BundleManifest) -> Result<Vec<u8>, BundleError> {
    validate_manifest(manifest)?;
    Ok(bitcode::encode(manifest))
}

pub fn decode_manifest(bytes: &[u8]) -> Result<BundleManifest, BundleError> {
    let manifest: BundleManifest =
        bitcode::decode(bytes).map_err(|error| BundleError::InvalidManifest(error.to_string()))?;
    validate_manifest(&manifest)?;
    Ok(manifest)
}

/// Validate a relative bundle path. Paths always use `/` separators and can
/// never escape the extraction root.
pub fn validate_path(path: &str) -> Result<(), BundleError> {
    if path.is_empty()
        || path.len() > MAX_PATH_LEN
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.contains('\0')
    {
        return Err(BundleError::InvalidPath(path.to_string()));
    }
    if path.chars().any(|character| character.is_control()) {
        return Err(BundleError::InvalidPath(path.to_string()));
    }
    for component in path.split('/') {
        if component.is_empty()
            || component == "."
            || component == ".."
            || component.len() > MAX_COMPONENT_LEN
        {
            return Err(BundleError::InvalidPath(path.to_string()));
        }
        if component.starts_with("..") && component.len() == 2 {
            return Err(BundleError::InvalidPath(path.to_string()));
        }
    }
    Ok(())
}

fn validate_content_type(content_type: &str) -> Result<(), BundleError> {
    if content_type.len() > MAX_CONTENT_TYPE_LEN
        || content_type.chars().any(|character| character.is_control())
    {
        return Err(BundleError::InvalidManifest(
            "invalid content type".to_string(),
        ));
    }
    Ok(())
}

fn parent_prefixes(path: &str) -> impl Iterator<Item = &str> {
    path.match_indices('/').map(|(index, _)| &path[..index])
}

pub(crate) fn validate_path_graph(
    file_paths: &[&str],
    directories: &[&str],
) -> Result<(), BundleError> {
    let mut files = HashSet::new();
    for path in file_paths {
        if !files.insert(*path) {
            return Err(BundleError::InvalidManifest(format!(
                "duplicate file path {path}"
            )));
        }
    }
    let mut dirs = HashSet::new();
    for path in directories {
        if !dirs.insert(*path) {
            return Err(BundleError::InvalidManifest(format!(
                "duplicate directory path {path}"
            )));
        }
        if files.contains(*path) {
            return Err(BundleError::InvalidManifest(format!(
                "path {path} is both a file and a directory"
            )));
        }
    }
    for path in file_paths.iter().chain(directories.iter()) {
        for prefix in parent_prefixes(path) {
            if files.contains(prefix) {
                return Err(BundleError::InvalidManifest(format!(
                    "path {path} conflicts with file parent {prefix}"
                )));
            }
        }
    }
    Ok(())
}

/// Full structural validation of an untrusted manifest.
///
/// Checks version, path safety/conflicts, block table bounds, extent coverage
/// (no gaps, overlaps, or out-of-block offsets), and monotonic file ordering
/// across solid blocks.
pub fn validate_manifest(manifest: &BundleManifest) -> Result<(), BundleError> {
    if manifest.version != BUNDLE_FORMAT_VERSION {
        return Err(BundleError::InvalidManifest(format!(
            "unsupported bundle version {}",
            manifest.version
        )));
    }
    if manifest.files.len() > MAX_BUNDLE_ENTRIES || manifest.directories.len() > MAX_BUNDLE_ENTRIES
    {
        return Err(BundleError::TooLarge("too many bundle entries".to_string()));
    }
    if manifest.kind == BundleKind::Text
        && (manifest.files.len() != 1 || !manifest.directories.is_empty())
    {
        return Err(BundleError::InvalidManifest(
            "text bundles must contain exactly one file".to_string(),
        ));
    }

    // Path validation and conflict detection (file cannot equal or be a
    // parent of another file/directory).
    for file in &manifest.files {
        validate_path(&file.path)?;
        validate_content_type(&file.content_type)?;
    }
    for directory in &manifest.directories {
        validate_path(directory)?;
    }
    let file_paths: Vec<&str> = manifest
        .files
        .iter()
        .map(|file| file.path.as_str())
        .collect();
    let directory_paths: Vec<&str> = manifest.directories.iter().map(String::as_str).collect();
    validate_path_graph(&file_paths, &directory_paths)?;

    if manifest.blocks.len() > MAX_BUNDLE_ENTRIES {
        return Err(BundleError::TooLarge("too many bundle blocks".to_string()));
    }
    let mut archive_size = 0u64;
    for (index, block) in manifest.blocks.iter().enumerate() {
        if block.index != index as u32 {
            return Err(BundleError::InvalidBlock(
                "block indices must be sequential".to_string(),
            ));
        }
        if block.uncompressed_size == 0
            || block.uncompressed_size as usize > MAX_BLOCK_UNCOMPRESSED_SIZE
        {
            return Err(BundleError::InvalidBlock(format!(
                "block {index} has invalid uncompressed size {}",
                block.uncompressed_size
            )));
        }
        if block.compressed_size == 0 {
            return Err(BundleError::InvalidBlock(format!(
                "block {index} has zero compressed size"
            )));
        }
        if block.compression == CompressionKind::None
            && block.compressed_size != block.uncompressed_size
        {
            return Err(BundleError::InvalidBlock(format!(
                "uncompressed block {index} size mismatch"
            )));
        }
        archive_size = archive_size
            .checked_add(u64::from(block.compressed_size))
            .ok_or_else(|| BundleError::InvalidManifest("archive size overflow".to_string()))?;
    }
    if archive_size != manifest.archive_size {
        return Err(BundleError::InvalidManifest(
            "archive size does not match block table".to_string(),
        ));
    }

    let mut total_file_size = 0u64;
    for file in &manifest.files {
        total_file_size = total_file_size
            .checked_add(file.size)
            .ok_or_else(|| BundleError::InvalidManifest("file size overflow".to_string()))?;
        if file.size == 0 {
            if !file.extents.is_empty() {
                return Err(BundleError::InvalidManifest(format!(
                    "empty file {} has extents",
                    file.path
                )));
            }
            if file.hash != blake3_digest(b"").map_err(BundleError::Integrity)? {
                return Err(BundleError::Integrity(format!(
                    "empty file {} has invalid hash",
                    file.path
                )));
            }
            continue;
        }
        if file.extents.is_empty() {
            return Err(BundleError::InvalidManifest(format!(
                "non-empty file {} has no extents",
                file.path
            )));
        }
        let mut next_file_offset = 0u64;
        let mut previous_block = 0u32;
        let mut has_previous = false;
        for extent in &file.extents {
            if extent.length == 0 {
                return Err(BundleError::InvalidManifest(format!(
                    "file {} has zero-length extent",
                    file.path
                )));
            }
            if extent.file_offset != next_file_offset {
                return Err(BundleError::InvalidManifest(format!(
                    "file {} extents are not contiguous",
                    file.path
                )));
            }
            if has_previous && extent.block_index < previous_block {
                return Err(BundleError::InvalidManifest(format!(
                    "file {} extents go backwards in blocks",
                    file.path
                )));
            }
            let Some(block) = manifest.blocks.get(extent.block_index as usize) else {
                return Err(BundleError::InvalidManifest(format!(
                    "file {} references missing block {}",
                    file.path, extent.block_index
                )));
            };
            let end = u64::from(extent.block_offset)
                .checked_add(u64::from(extent.length))
                .ok_or_else(|| BundleError::InvalidManifest("extent overflow".to_string()))?;
            if end > u64::from(block.uncompressed_size) {
                return Err(BundleError::InvalidManifest(format!(
                    "file {} extent exceeds block {}",
                    file.path, extent.block_index
                )));
            }
            next_file_offset = next_file_offset
                .checked_add(u64::from(extent.length))
                .ok_or_else(|| BundleError::InvalidManifest("file extent overflow".to_string()))?;
            previous_block = extent.block_index;
            has_previous = true;
        }
        if next_file_offset != file.size {
            return Err(BundleError::InvalidManifest(format!(
                "file {} extents do not cover declared size",
                file.path
            )));
        }
    }
    if total_file_size != manifest.total_uncompressed_size {
        return Err(BundleError::InvalidManifest(
            "total file size does not match manifest".to_string(),
        ));
    }

    // Every block byte must be covered exactly once by extents, and extents
    // must arrive in file order so streaming extraction can verify one file
    // hash at a time.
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
    let mut file_next_offset = vec![0u64; manifest.files.len()];
    let mut current_file: Option<usize> = None;
    for (block_index, mut extents) in by_block.into_iter().enumerate() {
        let block = &manifest.blocks[block_index];
        extents.sort_unstable_by_key(|(offset, _, _, _)| *offset);
        let mut next_offset = 0u32;
        for (block_offset, file_index, file_offset, length) in extents {
            if block_offset != next_offset {
                return Err(BundleError::InvalidManifest(format!(
                    "block {block_index} has gap or overlap at offset {block_offset}"
                )));
            }
            next_offset = next_offset
                .checked_add(length)
                .ok_or_else(|| BundleError::InvalidManifest("block offset overflow".to_string()))?;
            match current_file {
                None => {
                    for skipped in &manifest.files[..file_index] {
                        if skipped.size != 0 {
                            return Err(BundleError::InvalidManifest(format!(
                                "file {} is missing before {}",
                                skipped.path, manifest.files[file_index].path
                            )));
                        }
                    }
                    current_file = Some(file_index);
                }
                Some(previous) if file_index < previous => {
                    return Err(BundleError::InvalidManifest(
                        "bundle extents are not ordered by file".to_string(),
                    ));
                }
                Some(previous) if file_index > previous => {
                    if file_next_offset[previous] != manifest.files[previous].size {
                        return Err(BundleError::InvalidManifest(format!(
                            "file {} is incomplete before file {}",
                            manifest.files[previous].path, manifest.files[file_index].path
                        )));
                    }
                    for skipped in &manifest.files[previous + 1..file_index] {
                        if skipped.size != 0 {
                            return Err(BundleError::InvalidManifest(format!(
                                "file {} is missing before {}",
                                skipped.path, manifest.files[file_index].path
                            )));
                        }
                    }
                    current_file = Some(file_index);
                }
                Some(_) => {}
            }
            if file_offset != file_next_offset[file_index] {
                return Err(BundleError::InvalidManifest(format!(
                    "file {} extents are out of order",
                    manifest.files[file_index].path
                )));
            }
            file_next_offset[file_index] = file_next_offset[file_index]
                .checked_add(u64::from(length))
                .ok_or_else(|| BundleError::InvalidManifest("file offset overflow".to_string()))?;
        }
        if next_offset != block.uncompressed_size {
            return Err(BundleError::InvalidManifest(format!(
                "block {block_index} coverage does not match its size"
            )));
        }
    }
    for (index, file) in manifest.files.iter().enumerate() {
        if file_next_offset[index] != file.size {
            return Err(BundleError::InvalidManifest(format!(
                "file {} is incomplete",
                file.path
            )));
        }
    }

    Ok(())
}

/// Return false for already-compressed media and archive formats where Zstd
/// cannot plausibly reduce size.
pub fn should_compress_path(path: &str, content_type: &str) -> bool {
    let content_type = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if content_type.starts_with("image/")
        || content_type.starts_with("video/")
        || content_type.starts_with("audio/")
    {
        return matches!(
            content_type.as_str(),
            "image/svg+xml" | "image/bmp" | "image/x-icon" | "image/vnd.microsoft.icon"
        );
    }
    if matches!(
        content_type.as_str(),
        "application/zip"
            | "application/gzip"
            | "application/x-gzip"
            | "application/x-bzip2"
            | "application/x-xz"
            | "application/zstd"
            | "application/x-7z-compressed"
            | "application/vnd.rar"
            | "application/x-rar-compressed"
            | "application/pdf"
            | "font/woff"
            | "font/woff2"
            | "application/wasm"
    ) {
        return false;
    }
    let extension = path
        .rsplit('/')
        .next()
        .unwrap_or(path)
        .rsplit_once('.')
        .map(|(_, extension)| extension.to_ascii_lowercase());
    !matches!(
        extension.as_deref(),
        Some(
            "jpg"
                | "jpeg"
                | "png"
                | "gif"
                | "webp"
                | "avif"
                | "heic"
                | "heif"
                | "mp3"
                | "aac"
                | "ogg"
                | "opus"
                | "flac"
                | "m4a"
                | "mp4"
                | "mkv"
                | "webm"
                | "mov"
                | "avi"
                | "zip"
                | "gz"
                | "gzip"
                | "bz2"
                | "xz"
                | "zst"
                | "zstd"
                | "7z"
                | "rar"
                | "lz4"
                | "br"
                | "jar"
                | "war"
                | "apk"
                | "dmg"
                | "pdf"
                | "woff"
                | "woff2"
                | "wasm"
                | "docx"
                | "xlsx"
                | "pptx"
                | "epub"
        )
    )
}

/// Incremental BLAKE3 helper re-exported for callers hashing file ranges.
pub fn new_file_hasher() -> Blake3Hasher {
    Blake3Hasher::new()
}
