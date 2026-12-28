//! Browser-side bundle preparation and streaming download/decryption.
//!
//! File data is read in bounded slices (at most one 8 MiB solid block plus
//! compressed output). Network downloads use fetch's ReadableStream and feed
//! the incremental content decryptor and bundle extractor; the browser never
//! has to buffer the whole ciphertext or plaintext bundle.

use mitsuzo_bundle::{
    ArchiveExtractor, BlockPlan, BundleInputFile, BundleManifest, BundlePlan, ExtractedChunk,
    compress_block, encode_manifest, validate_manifest,
};
use mitsuzo_core::{
    Blake3Hasher, ContentCipherKind, ContentStreamDecoder, V2CommitmentContext, blake3_digest,
    get_ciphertext_size, verify_v2_commitment,
};
use mitsuzo_types::{
    CAPSULE_COMMITMENT_RECORD_LEN, GetPasteV2Header, PROTOCOL_VERSION_CAPSULE,
    v2_commitment_ciphertext_len,
};
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::{ReadableStreamDefaultReader, RequestInit, Response};

#[derive(Clone, PartialEq)]
pub struct WebFile {
    pub file: web_sys::File,
    pub path: String,
    pub content_type: String,
    pub size: u64,
}

#[derive(Clone)]
pub enum BundleInput {
    File(WebFile),
    Memory {
        path: String,
        content_type: String,
        bytes: Vec<u8>,
    },
}

impl BundleInput {
    pub fn descriptor(&self) -> BundleInputFile {
        match self {
            Self::File(file) => BundleInputFile {
                path: file.path.clone(),
                size: file.size,
                content_type: file.content_type.clone(),
            },
            Self::Memory {
                path,
                content_type,
                bytes,
            } => BundleInputFile {
                path: path.clone(),
                size: bytes.len() as u64,
                content_type: content_type.clone(),
            },
        }
    }
}

pub struct PreparedBundle {
    pub manifest: BundleManifest,
    pub encoded_manifest: Vec<u8>,
    pub archive_hash: [u8; 32],
    pub compressed_sizes: Vec<u32>,
}

async fn read_range(input: &BundleInput, offset: u64, len: usize) -> Result<Vec<u8>, String> {
    if len == 0 {
        return Ok(Vec::new());
    }
    match input {
        BundleInput::Memory { bytes, .. } => {
            let start = usize::try_from(offset).map_err(|_| "offset overflow".to_string())?;
            let end = start
                .checked_add(len)
                .ok_or_else(|| "range overflow".to_string())?;
            bytes
                .get(start..end)
                .map(|slice| slice.to_vec())
                .ok_or_else(|| "range out of bounds".to_string())
        }
        BundleInput::File(file) => {
            let end = offset
                .checked_add(len as u64)
                .ok_or_else(|| "range overflow".to_string())?;
            let blob = file
                .file
                .slice_with_f64_and_f64(offset as f64, end as f64)
                .map_err(|error| format!("Failed to slice file: {error:?}"))?;
            let gloo_blob: gloo_file::Blob = blob.into();
            let bytes = gloo_file::futures::read_as_bytes(&gloo_blob)
                .await
                .map_err(|error| format!("Failed to read file slice: {error:?}"))?;
            if bytes.len() != len {
                return Err("Short file read".to_string());
            }
            Ok(bytes)
        }
    }
}

fn empty_digest() -> Result<[u8; 32], String> {
    blake3_digest(b"").map_err(|error| format!("BLAKE3 failed: {error}"))
}

/// Prepass: hash every file, compress every solid block to compute exact block
/// sizes, and compute the archive hash. Only one block is held at a time.
/// Prepass with progress reporting per solid block (hashing + compression).
pub async fn prepare_bundle_with_progress(
    plan: &BundlePlan,
    inputs: &[BundleInput],
    mut on_progress: impl FnMut(usize, usize),
) -> Result<PreparedBundle, String> {
    let empty = empty_digest()?;
    let mut hashed = vec![false; plan.files.len()];
    let mut hashes = vec![empty; plan.files.len()];
    for (index, file) in plan.files.iter().enumerate() {
        if file.size == 0 {
            hashed[index] = true;
        }
    }
    let mut compressed_sizes = vec![0u32; plan.blocks.len()];
    let mut active: Option<(usize, Blake3Hasher)> = None;
    let mut archive_hasher = Blake3Hasher::new();
    let total_blocks = plan.blocks.len();
    on_progress(0, total_blocks);
    for block in &plan.blocks {
        let mut raw = vec![0u8; block.uncompressed_size as usize];
        for segment in &block.segments {
            let start = segment.block_offset as usize;
            let end = start + segment.length as usize;
            let bytes = read_range(
                &inputs[segment.file_index],
                segment.file_offset,
                segment.length as usize,
            )
            .await?;
            raw[start..end].copy_from_slice(&bytes);
            if active.as_ref().map(|(index, _)| *index) != Some(segment.file_index) {
                if let Some((index, mut hasher)) = active.take() {
                    let mut digest = [0u8; 32];
                    hasher
                        .squeeze(&mut digest)
                        .map_err(|error| format!("BLAKE3 failed: {error}"))?;
                    hashes[index] = digest;
                    hashed[index] = true;
                }
                active = Some((segment.file_index, Blake3Hasher::new()));
            }
            active
                .as_mut()
                .expect("active hasher")
                .1
                .absorb(&raw[start..end])
                .map_err(|error| format!("BLAKE3 failed: {error}"))?;
        }
        let compressed = compress_block(&raw, block.compression, block.uncompressed_size)
            .map_err(|error| error.to_string())?;
        let size = u32::try_from(compressed.len()).map_err(|_| "Block too large".to_string())?;
        compressed_sizes[block.index as usize] = size;
        archive_hasher
            .absorb(&compressed)
            .map_err(|error| format!("BLAKE3 failed: {error}"))?;
        on_progress(block.index as usize + 1, total_blocks);
        crate::utils::sleep_ms(0).await;
    }
    if let Some((index, mut hasher)) = active.take() {
        let mut digest = [0u8; 32];
        hasher
            .squeeze(&mut digest)
            .map_err(|error| format!("BLAKE3 failed: {error}"))?;
        hashes[index] = digest;
        hashed[index] = true;
    }
    if hashed.iter().any(|value| !value) {
        return Err("Some files were not hashed".to_string());
    }
    let manifest = plan
        .build_manifest(&hashes, &compressed_sizes)
        .map_err(|error| error.to_string())?;
    let encoded_manifest = encode_manifest(&manifest).map_err(|error| error.to_string())?;
    let mut archive_hash = [0u8; 32];
    archive_hasher
        .squeeze(&mut archive_hash)
        .map_err(|error| format!("BLAKE3 failed: {error}"))?;
    Ok(PreparedBundle {
        manifest,
        encoded_manifest,
        archive_hash,
        compressed_sizes,
    })
}

/// Read and compress one solid block for the upload pass.
pub async fn build_compressed_block(
    block: &BlockPlan,
    inputs: &[BundleInput],
) -> Result<Vec<u8>, String> {
    let mut raw = vec![0u8; block.uncompressed_size as usize];
    for segment in &block.segments {
        let start = segment.block_offset as usize;
        let end = start + segment.length as usize;
        let bytes = read_range(
            &inputs[segment.file_index],
            segment.file_offset,
            segment.length as usize,
        )
        .await?;
        raw[start..end].copy_from_slice(&bytes);
    }
    compress_block(&raw, block.compression, block.uncompressed_size)
        .map_err(|error| error.to_string())
}

pub struct FetchStream {
    pub status: u16,
    pub reader: ReadableStreamDefaultReader,
}

pub async fn fetch_stream(url: &str, headers: &[(String, String)]) -> Result<FetchStream, String> {
    let window = web_sys::window().ok_or_else(|| "Failed to get browser window".to_string())?;
    let request_headers = web_sys::Headers::new().map_err(|error| format!("{error:?}"))?;
    for (key, value) in headers {
        request_headers
            .set(key, value)
            .map_err(|error| format!("Invalid request header: {error:?}"))?;
    }
    let init = RequestInit::new();
    init.set_method("GET");
    init.set_headers(&request_headers);
    let promise = window.fetch_with_str_and_init(url, &init);
    let value = JsFuture::from(promise)
        .await
        .map_err(|error| format!("Network request failed: {error:?}"))?;
    let response: Response = value
        .dyn_into()
        .map_err(|_| "Invalid fetch response".to_string())?;
    let status = response.status();
    let body = response
        .body()
        .ok_or_else(|| "Response has no body stream".to_string())?;
    let reader: ReadableStreamDefaultReader = body.get_reader().unchecked_into();
    Ok(FetchStream { status, reader })
}

pub async fn next_stream_chunk(
    reader: &ReadableStreamDefaultReader,
) -> Result<Option<Vec<u8>>, String> {
    let value = JsFuture::from(reader.read())
        .await
        .map_err(|error| format!("Stream read failed: {error:?}"))?;
    let done = js_sys::Reflect::get(&value, &wasm_bindgen::JsValue::from_str("done"))
        .map_err(|error| format!("Invalid stream read result: {error:?}"))?;
    if done.as_bool().unwrap_or(false) {
        return Ok(None);
    }
    let value = js_sys::Reflect::get(&value, &wasm_bindgen::JsValue::from_str("value"))
        .map_err(|error| format!("Invalid stream read value: {error:?}"))?;
    if value.is_null() || value.is_undefined() {
        return Ok(Some(Vec::new()));
    }
    let array = js_sys::Uint8Array::new(&value);
    Ok(Some(array.to_vec()))
}

pub async fn read_all_remaining(reader: &ReadableStreamDefaultReader) -> Result<Vec<u8>, String> {
    let mut output = Vec::new();
    while let Some(chunk) = next_stream_chunk(reader).await? {
        output.extend_from_slice(&chunk);
    }
    Ok(output)
}

/// Read the length-prefixed metadata frame, leaving any ciphertext bytes that
/// arrived in the same stream chunk in `pending`.
pub async fn read_frame_from_stream(
    reader: &ReadableStreamDefaultReader,
    pending: &mut Vec<u8>,
) -> Result<Vec<u8>, String> {
    loop {
        if pending.len() >= 4 {
            let len = u32::from_le_bytes([pending[0], pending[1], pending[2], pending[3]]) as usize;
            let total = 4usize
                .checked_add(len)
                .ok_or_else(|| "Invalid frame length".to_string())?;
            if total > 64 * 1024 * 1024 {
                return Err("Paste metadata frame is too large".to_string());
            }
            if pending.len() >= total {
                let rest = pending.split_off(total);
                let frame = std::mem::replace(pending, rest);
                return Ok(frame);
            }
        }
        match next_stream_chunk(reader).await? {
            Some(chunk) => pending.extend_from_slice(&chunk),
            None => return Err("Truncated paste metadata frame".to_string()),
        }
    }
}

pub type ChunkCallback<'a> = dyn FnMut(usize, u64, &[u8]) -> Result<(), String> + 'a;

pub struct ExtractCallbacks<'a> {
    pub on_chunk: &'a mut ChunkCallback<'a>,
    pub on_progress: &'a mut dyn FnMut(u64, u64),
}

/// Decrypt and extract a v2 payload stream. Each extracted chunk is delivered
/// to `on_chunk` in order; only one solid block is decompressed at a time.
#[allow(clippy::too_many_arguments)]
pub async fn extract_v2_stream(
    reader: &ReadableStreamDefaultReader,
    pending: &mut Vec<u8>,
    header: &GetPasteV2Header,
    manifest: &BundleManifest,
    manifest_hash: &[u8; 32],
    cek: &[u8; 32],
    only_file: Option<&str>,
    callbacks: &mut ExtractCallbacks<'_>,
) -> Result<(), String> {
    validate_manifest(manifest).map_err(|error| error.to_string())?;
    let cipher = match header.cipher {
        mitsuzo_types::CipherSuite::ChaCha20Poly1305 => ContentCipherKind::ChaCha20Poly1305,
        mitsuzo_types::CipherSuite::XChaCha20Poly1305 => ContentCipherKind::XChaCha20Poly1305,
    };
    let archive_size =
        usize::try_from(manifest.archive_size).map_err(|_| "Archive is too large".to_string())?;
    let data_cipher_len = get_ciphertext_size(archive_size) as u64;
    let commitment_len = if header.protocol_version == PROTOCOL_VERSION_CAPSULE {
        CAPSULE_COMMITMENT_RECORD_LEN
    } else {
        v2_commitment_ciphertext_len(header.id.len())
    };
    let expected_total = data_cipher_len
        .checked_add(commitment_len as u64)
        .ok_or_else(|| "Ciphertext size overflow".to_string())?;
    if header.ciphertext_size != expected_total {
        return Err("Header ciphertext size is inconsistent".to_string());
    }
    let mut decoder = ContentStreamDecoder::new(
        cipher,
        cek,
        &header.nonce,
        header.total_chunks,
        manifest.archive_size,
    )?;
    let mut extractor =
        ArchiveExtractor::new(manifest, only_file).map_err(|error| error.to_string())?;
    let mut data_remaining = data_cipher_len;
    let mut commitment = Vec::with_capacity(commitment_len);
    let mut plaintext = Vec::new();
    let mut received = 0u64;

    let mut consume = |bytes: &[u8],
                       plaintext: &mut Vec<u8>,
                       decoder: &mut ContentStreamDecoder,
                       extractor: &mut ArchiveExtractor<'_>,
                       callback: &mut ExtractCallbacks<'_>|
     -> Result<(), String> {
        received = received
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| "Response size overflow".to_string())?;
        let mut rest = bytes;
        if data_remaining > 0 {
            let take = (data_remaining as usize).min(rest.len());
            decoder.push(&rest[..take], plaintext)?;
            if !plaintext.is_empty() {
                extractor
                    .feed(plaintext, &mut |chunk: ExtractedChunk<'_>| {
                        (callback.on_chunk)(chunk.file_index, chunk.file_offset, chunk.data)
                            .map_err(mitsuzo_bundle::BundleError::Io)
                    })
                    .map_err(|error| error.to_string())?;
                plaintext.clear();
            }
            data_remaining -= take as u64;
            rest = &rest[take..];
        }
        if !rest.is_empty() {
            if commitment.len() + rest.len() > commitment_len {
                return Err("Received trailing ciphertext after commitment".to_string());
            }
            commitment.extend_from_slice(rest);
        }
        (callback.on_progress)(received, expected_total);
        Ok(())
    };

    if !pending.is_empty() {
        let leftover = std::mem::take(pending);
        consume(
            &leftover,
            &mut plaintext,
            &mut decoder,
            &mut extractor,
            callbacks,
        )?;
    }
    while let Some(chunk) = next_stream_chunk(reader).await? {
        consume(
            &chunk,
            &mut plaintext,
            &mut decoder,
            &mut extractor,
            callbacks,
        )?;
    }
    if received != expected_total || data_remaining != 0 || commitment.len() != commitment_len {
        return Err("Ciphertext was truncated or had the wrong length".to_string());
    }
    decoder.finish()?;
    let committed = if header.protocol_version == PROTOCOL_VERSION_CAPSULE {
        mitsuzo_capsule::verify_online_capsule_commitment(header, &commitment, cek)
            .map_err(|error| error.to_string())?
            .archive_hash
    } else {
        verify_v2_commitment(
            cipher,
            cek,
            &header.nonce,
            &commitment,
            V2CommitmentContext {
                paste_id: &header.id,
                total_chunks: header.total_chunks,
                archive_len: manifest.archive_size,
                manifest_hash,
            },
        )
        .map_err(|error| error.to_string())?
    };
    let summary = extractor.finish().map_err(|error| error.to_string())?;
    if summary.archive_hash != committed {
        return Err("Archive hash does not match authenticated commitment".to_string());
    }
    Ok(())
}

/// Build a minimal USTAR tar archive in ordered chunks while extraction
/// streams by. `emit` receives each produced tar chunk.
pub struct TarStream {
    current_file: Option<usize>,
    written: u64,
    files: Vec<(String, u64)>,
    next_file: usize,
    started: bool,
}

impl TarStream {
    pub fn new(manifest: &BundleManifest) -> Self {
        Self {
            current_file: None,
            written: 0,
            files: manifest
                .files
                .iter()
                .map(|file| (file.path.clone(), file.size))
                .collect(),
            next_file: 0,
            started: false,
        }
    }

    fn tar_header(name: &str, size: u64) -> Result<[u8; 512], String> {
        let (prefix, name) = if name.len() <= 100 {
            ("", name)
        } else if let Some(index) = name.rfind('/') {
            let (head, tail) = name.split_at(index);
            let tail = &tail[1..];
            if head.len() > 155 || tail.len() > 100 || tail.is_empty() {
                return Err("Path is too long for tar export".to_string());
            }
            (head, tail)
        } else {
            return Err("Path is too long for tar export".to_string());
        };
        let mut header = [0u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[100..107].copy_from_slice(b"0000644");
        header[108..115].copy_from_slice(b"0000000");
        header[116..123].copy_from_slice(b"0000000");
        let size_field = format!("{:011o}\0", size);
        if size_field.len() != 12 {
            return Err("File is too large for tar export".to_string());
        }
        header[124..136].copy_from_slice(size_field.as_bytes());
        header[136..147].copy_from_slice(b"00000000000");
        header[148..156].copy_from_slice(b"        ");
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        header[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
        let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
        let checksum_field = format!("{:06o}\0 ", checksum);
        header[148..156].copy_from_slice(checksum_field.as_bytes());
        Ok(header)
    }

    fn emit_file_header(
        &mut self,
        index: usize,
        emit: &mut dyn FnMut(Vec<u8>) -> Result<(), String>,
    ) -> Result<(), String> {
        let (name, size) = self.files[index].clone();
        emit(Self::tar_header(&name, size)?.to_vec())?;
        Ok(())
    }

    pub fn on_chunk(
        &mut self,
        file_index: usize,
        data: &[u8],
        emit: &mut dyn FnMut(Vec<u8>) -> Result<(), String>,
    ) -> Result<(), String> {
        if !self.started {
            self.started = true;
        }
        if self.current_file != Some(file_index) {
            if self.current_file.is_some() {
                let padding = (512 - (self.written % 512)) % 512;
                if padding > 0 {
                    emit(vec![0u8; padding as usize])?;
                }
            }
            while self.next_file < file_index {
                let index = self.next_file;
                self.emit_file_header(index, emit)?;
                self.next_file += 1;
            }
            if self.current_file != Some(file_index) && self.next_file <= file_index {
                if self.next_file == file_index {
                    self.emit_file_header(file_index, emit)?;
                }
                self.next_file = file_index + 1;
            }
            self.current_file = Some(file_index);
            self.written = 0;
        }
        self.written += data.len() as u64;
        emit(data.to_vec())?;
        Ok(())
    }

    pub fn finish(
        mut self,
        emit: &mut dyn FnMut(Vec<u8>) -> Result<(), String>,
    ) -> Result<(), String> {
        if self.current_file.is_some() {
            let padding = (512 - (self.written % 512)) % 512;
            if padding > 0 {
                emit(vec![0u8; padding as usize])?;
            }
        }
        while self.next_file < self.files.len() {
            let index = self.next_file;
            self.emit_file_header(index, emit)?;
            self.next_file += 1;
        }
        emit(vec![0u8; 1024])?;
        Ok(())
    }
}
