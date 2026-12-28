use crate::error::BundleError;
use crate::manifest::{
    BUNDLE_FORMAT_VERSION, BundleBlock, BundleFile, BundleKind, BundleManifest, CompressionKind,
    FileExtent, MAX_BLOCK_UNCOMPRESSED_SIZE, SOLID_BLOCK_SIZE, should_compress_path,
    validate_manifest, validate_path, validate_path_graph,
};

#[derive(Debug, Clone)]
pub struct BundleInputFile {
    pub path: String,
    pub size: u64,
    pub content_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockSegment {
    pub file_index: usize,
    pub file_offset: u64,
    pub block_offset: u32,
    pub length: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockPlan {
    pub index: u32,
    pub compression: CompressionKind,
    pub uncompressed_size: u32,
    pub segments: Vec<BlockSegment>,
}

/// Deterministic layout for solid blocks and file extents. It depends only on
/// file sizes, paths, and MIME types, so clients can compute it before reading
/// or encrypting content.
#[derive(Debug, Clone)]
pub struct BundlePlan {
    pub kind: BundleKind,
    pub files: Vec<BundleInputFile>,
    pub directories: Vec<String>,
    pub blocks: Vec<BlockPlan>,
    pub file_extents: Vec<Vec<FileExtent>>,
    pub total_uncompressed_size: u64,
}

impl BundlePlan {
    pub fn plan(
        kind: BundleKind,
        files: Vec<BundleInputFile>,
        mut directories: Vec<String>,
    ) -> Result<Self, BundleError> {
        for file in &files {
            validate_path(&file.path)?;
        }
        for directory in &directories {
            validate_path(directory)?;
        }
        let file_paths: Vec<&str> = files.iter().map(|file| file.path.as_str()).collect();
        let directory_paths: Vec<&str> = directories.iter().map(String::as_str).collect();
        validate_path_graph(&file_paths, &directory_paths)?;
        for file in &files {
            if file.content_type.len() > crate::manifest::MAX_CONTENT_TYPE_LEN
                || file
                    .content_type
                    .chars()
                    .any(|character| character.is_control())
            {
                return Err(BundleError::InvalidManifest(
                    "invalid content type".to_string(),
                ));
            }
        }
        directories.sort();
        directories.dedup();

        let mut blocks: Vec<BlockPlan> = Vec::new();
        let mut file_extents = vec![Vec::new(); files.len()];
        let mut total_uncompressed_size = 0u64;

        for (file_index, file) in files.iter().enumerate() {
            total_uncompressed_size = total_uncompressed_size
                .checked_add(file.size)
                .ok_or_else(|| BundleError::TooLarge("total bundle size overflow".to_string()))?;
            if file.size == 0 {
                continue;
            }
            let compression = if should_compress_path(&file.path, &file.content_type) {
                CompressionKind::Zstd
            } else {
                CompressionKind::None
            };
            let mut file_offset = 0u64;
            while file_offset < file.size {
                let needs_new_block = blocks.last().is_none_or(|block| {
                    block.compression != compression
                        || block.uncompressed_size as usize == SOLID_BLOCK_SIZE
                });
                if needs_new_block {
                    let index = u32::try_from(blocks.len())
                        .map_err(|_| BundleError::TooLarge("too many blocks".to_string()))?;
                    blocks.push(BlockPlan {
                        index,
                        compression,
                        uncompressed_size: 0,
                        segments: Vec::new(),
                    });
                }
                let block = blocks.last_mut().expect("block was just ensured");
                let available = SOLID_BLOCK_SIZE - block.uncompressed_size as usize;
                let remaining = usize::try_from(file.size - file_offset)
                    .map_err(|_| BundleError::TooLarge("file is too large".to_string()))?;
                let length = available.min(remaining).min(MAX_BLOCK_UNCOMPRESSED_SIZE);
                let length_u32 = u32::try_from(length)
                    .map_err(|_| BundleError::TooLarge("segment is too large".to_string()))?;
                let block_offset = block.uncompressed_size;
                block.segments.push(BlockSegment {
                    file_index,
                    file_offset,
                    block_offset,
                    length: length_u32,
                });
                block.uncompressed_size = block
                    .uncompressed_size
                    .checked_add(length_u32)
                    .ok_or_else(|| BundleError::TooLarge("block size overflow".to_string()))?;
                file_extents[file_index].push(FileExtent {
                    file_offset,
                    block_index: block.index,
                    block_offset,
                    length: length_u32,
                });
                file_offset += length as u64;
            }
        }
        Ok(Self {
            kind,
            files,
            directories,
            blocks,
            file_extents,
            total_uncompressed_size,
        })
    }

    pub fn block_count(&self) -> usize {
        self.blocks.len()
    }

    /// Build the final manifest after hashing files and compressing blocks.
    pub fn build_manifest(
        &self,
        file_hashes: &[[u8; 32]],
        compressed_sizes: &[u32],
    ) -> Result<BundleManifest, BundleError> {
        if file_hashes.len() != self.files.len() {
            return Err(BundleError::InvalidManifest(
                "file hash count mismatch".to_string(),
            ));
        }
        if compressed_sizes.len() != self.blocks.len() {
            return Err(BundleError::InvalidBlock(
                "compressed block size count mismatch".to_string(),
            ));
        }
        let mut blocks = Vec::with_capacity(self.blocks.len());
        let mut archive_size = 0u64;
        for (block, compressed_size) in self.blocks.iter().zip(compressed_sizes) {
            if *compressed_size == 0 {
                return Err(BundleError::InvalidBlock(
                    "compressed block is empty".to_string(),
                ));
            }
            if block.compression == CompressionKind::None
                && *compressed_size != block.uncompressed_size
            {
                return Err(BundleError::InvalidBlock(
                    "uncompressed block size mismatch".to_string(),
                ));
            }
            archive_size = archive_size
                .checked_add(u64::from(*compressed_size))
                .ok_or_else(|| BundleError::TooLarge("archive size overflow".to_string()))?;
            blocks.push(BundleBlock {
                index: block.index,
                compression: block.compression,
                uncompressed_size: block.uncompressed_size,
                compressed_size: *compressed_size,
            });
        }
        let files = self
            .files
            .iter()
            .enumerate()
            .map(|(index, file)| BundleFile {
                path: file.path.clone(),
                size: file.size,
                hash: file_hashes[index],
                content_type: file.content_type.clone(),
                extents: self.file_extents[index].clone(),
            })
            .collect();
        let manifest = BundleManifest {
            version: BUNDLE_FORMAT_VERSION,
            kind: self.kind,
            directories: self.directories.clone(),
            files,
            blocks,
            total_uncompressed_size: self.total_uncompressed_size,
            archive_size,
        };
        validate_manifest(&manifest)?;
        Ok(manifest)
    }
}
