use super::{ContentCipher, compute_burn_receipt, encrypt_setup, fetch_xwing_key, finish_decrypt};
use base64::Engine as _;
use bytes::Bytes;
use colored::*;
use eyre::Context as _;
use futures::{Stream, StreamExt};
use mitsuzo_bundle::{
    ArchiveExtractor, BlockPlan, BundleInputFile, BundleKind, BundleManifest, BundlePlan,
    ExtractedChunk, compress_block, decode_manifest, encode_manifest, validate_manifest,
};
use mitsuzo_core::{
    Blake3Hasher, ContentCipherKind, ContentStreamDecoder, ContentStreamEncoder,
    V2CommitmentContext, account_id_matches_query, blake3_digest, decrypt_metadata,
    encrypt_metadata, encrypt_v2_commitment, get_ciphertext_size,
    open_content_key_for_legacy_xwing, open_content_key_for_recipient,
    open_content_key_for_xwing_account, seal_content_key_for_xwing, unwrap_content_key,
    verify_v2_commitment,
};
use mitsuzo_types::{
    AccountProfileResponse, CAPSULE_COMMITMENT_RECORD_LEN, CipherSuite, CreatePasteV2Request,
    DataType, GetPasteV2Header, InitPasteResponse, KeyEnvelope, PROTOCOL_VERSION_CAPSULE,
    PROTOCOL_VERSION_ENCRYPTED_BUNDLE, RecipientEnvelope, VersionedPasteFrame, encode_v2_create,
    split_versioned_paste_frame, v2_commitment_ciphertext_len,
};
use reqwest::{Client, StatusCode};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const UPLOAD_CHUNK_SIZE: usize = mitsuzo_types::UPLOAD_CHUNK_SIZE;
const CHUNK_SIZE: usize = mitsuzo_types::CHUNK_SIZE;

pub struct GetOptions {
    pub output: Option<String>,
    pub list: bool,
    pub file: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct V2KeyAccess {
    pub password_kek: Option<[u8; 32]>,
    pub recipient: Option<RecipientAccess>,
}

#[derive(Debug, Clone, Copy)]
pub struct RecipientAccess {
    pub scalar: [u8; 32],
    pub recipient_kid: Option<[u8; 32]>,
    pub xwing_kid: [u8; 32],
}

pub struct CreateBundleOptions {
    pub cipher: ContentCipher,
    pub files: Vec<String>,
    pub try_count: u32,
    pub ttl: u32,
    pub burn_after_read: bool,
    pub to: Option<String>,
}

type HttpByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send + 'static>>;

enum InputData {
    File(PathBuf),
    Memory(Vec<u8>),
}

struct InputEntry {
    file: BundleInputFile,
    data: InputData,
}

struct RangeReader<'a> {
    inputs: &'a [InputEntry],
    open: Option<(usize, File)>,
}

impl<'a> RangeReader<'a> {
    fn new(inputs: &'a [InputEntry]) -> Self {
        Self { inputs, open: None }
    }

    fn read_range(&mut self, input: usize, offset: u64, buf: &mut [u8]) -> eyre::Result<()> {
        let entry = self
            .inputs
            .get(input)
            .ok_or_else(|| eyre::eyre!("invalid input index"))?;
        match &entry.data {
            InputData::Memory(bytes) => {
                let start = usize::try_from(offset)?;
                let end = start
                    .checked_add(buf.len())
                    .ok_or_else(|| eyre::eyre!("input range overflow"))?;
                let slice = bytes
                    .get(start..end)
                    .ok_or_else(|| eyre::eyre!("input range out of bounds"))?;
                buf.copy_from_slice(slice);
                Ok(())
            }
            InputData::File(path) => {
                if self.open.as_ref().map(|(index, _)| *index) != Some(input) {
                    self.open = Some((input, File::open(path)?));
                }
                let (_, file) = self.open.as_mut().expect("opened input file");
                file.seek(SeekFrom::Start(offset))?;
                file.read_exact(buf)?;
                Ok(())
            }
        }
    }
}

fn collect_directory(
    root_path: &Path,
    bundle_prefix: &str,
    files: &mut Vec<InputEntry>,
    directories: &mut Vec<String>,
) -> eyre::Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(root_path)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            eyre::bail!(
                "Refusing to follow symlink in bundle: {}",
                entry.path().display()
            );
        }
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| eyre::eyre!("Non-UTF-8 file name in {}", root_path.display()))?;
        let bundle_path = format!("{bundle_prefix}/{name}");
        if file_type.is_dir() {
            directories.push(bundle_path.clone());
            collect_directory(&entry.path(), &bundle_path, files, directories)?;
        } else if file_type.is_file() {
            let metadata = entry.metadata()?;
            let content_type = mime_guess::from_path(entry.path())
                .first_or_octet_stream()
                .essence_str()
                .to_string();
            files.push(InputEntry {
                file: BundleInputFile {
                    path: bundle_path,
                    size: metadata.len(),
                    content_type,
                },
                data: InputData::File(entry.path()),
            });
        }
    }
    Ok(())
}

fn collect_inputs(paths: &[String]) -> eyre::Result<(BundleKind, Vec<InputEntry>, Vec<String>)> {
    if paths.is_empty() {
        let mut buffer = Vec::new();
        std::io::stdin().read_to_end(&mut buffer)?;
        if buffer.is_empty() {
            eyre::bail!("Input is empty");
        }
        let file = BundleInputFile {
            path: "paste.txt".to_string(),
            size: buffer.len() as u64,
            content_type: "text/plain; charset=utf-8".to_string(),
        };
        return Ok((
            BundleKind::Text,
            vec![InputEntry {
                file,
                data: InputData::Memory(buffer),
            }],
            Vec::new(),
        ));
    }
    let mut files = Vec::new();
    let mut directories = Vec::new();
    for raw in paths {
        if raw == "-" {
            eyre::bail!("Cannot mix stdin '-' with --file paths");
        }
        let path = Path::new(raw);
        let metadata = std::fs::symlink_metadata(path)
            .wrap_err_with(|| format!("Failed to inspect {}", path.display()))?;
        if metadata.file_type().is_symlink() {
            eyre::bail!("Refusing to follow symlink: {}", path.display());
        }
        if metadata.is_dir() {
            let root_name = path
                .file_name()
                .and_then(|name| name.to_str())
                .filter(|name| !name.is_empty() && *name != "." && *name != "..")
                .ok_or_else(|| eyre::eyre!("Invalid directory name: {}", path.display()))?;
            directories.push(root_name.to_string());
            collect_directory(path, root_name, &mut files, &mut directories)?;
        } else if metadata.is_file() {
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| eyre::eyre!("Invalid file name: {}", path.display()))?;
            let content_type = mime_guess::from_path(path)
                .first_or_octet_stream()
                .essence_str()
                .to_string();
            files.push(InputEntry {
                file: BundleInputFile {
                    path: name.to_string(),
                    size: metadata.len(),
                    content_type,
                },
                data: InputData::File(path.to_path_buf()),
            });
        } else {
            eyre::bail!("Unsupported input type: {}", path.display());
        }
    }
    Ok((BundleKind::Files, files, directories))
}

fn empty_digest() -> eyre::Result<[u8; 32]> {
    blake3_digest(b"").map_err(|error| eyre::eyre!(error))
}

/// First pass: hash files, compress each solid block to learn its exact size,
/// and compute the archive hash without retaining the archive in memory.
#[allow(clippy::type_complexity)]
fn prepare_bundle(
    plan: &BundlePlan,
    inputs: &[InputEntry],
) -> eyre::Result<(BundleManifest, Vec<u8>, [u8; 32], Vec<u32>)> {
    let mut masks = vec![0u8; plan.files.len()];
    let empty = empty_digest()?;
    for (index, file) in plan.files.iter().enumerate() {
        if file.size == 0 {
            masks[index] = 1;
        }
    }
    let mut hashes = vec![empty; plan.files.len()];
    let mut compressed_sizes = vec![0u32; plan.blocks.len()];
    let mut active: Option<(usize, Blake3Hasher)> = None;
    let mut archive_hasher = Blake3Hasher::new();
    let mut reader = RangeReader::new(inputs);

    for block in &plan.blocks {
        let mut raw = vec![0u8; block.uncompressed_size as usize];
        for segment in &block.segments {
            let start = segment.block_offset as usize;
            let end = start + segment.length as usize;
            reader.read_range(
                segment.file_index,
                segment.file_offset,
                &mut raw[start..end],
            )?;
            if active.as_ref().map(|(index, _)| *index) != Some(segment.file_index) {
                if let Some((index, mut hasher)) = active.take() {
                    let mut digest = [0u8; 32];
                    hasher
                        .squeeze(&mut digest)
                        .map_err(|error| eyre::eyre!("BLAKE3 failed: {error}"))?;
                    hashes[index] = digest;
                    masks[index] = 1;
                }
                let hasher = Blake3Hasher::new();
                active = Some((segment.file_index, hasher));
            }
            active
                .as_mut()
                .expect("active hasher")
                .1
                .absorb(&raw[start..end])
                .map_err(|error| eyre::eyre!("BLAKE3 failed: {error}"))?;
        }
        let compressed = compress_block(&raw, block.compression, block.uncompressed_size)
            .map_err(|error| eyre::eyre!(error.to_string()))?;
        let size = u32::try_from(compressed.len())
            .map_err(|_| eyre::eyre!("Compressed block is too large"))?;
        compressed_sizes[block.index as usize] = size;
        archive_hasher
            .absorb(&compressed)
            .map_err(|error| eyre::eyre!("BLAKE3 failed: {error}"))?;
    }
    if let Some((index, mut hasher)) = active.take() {
        let mut digest = [0u8; 32];
        hasher
            .squeeze(&mut digest)
            .map_err(|error| eyre::eyre!("BLAKE3 failed: {error}"))?;
        hashes[index] = digest;
        masks[index] = 1;
    }
    for (index, file) in plan.files.iter().enumerate() {
        if masks[index] == 0 && file.size != 0 {
            eyre::bail!("Internal error: file {} was not hashed", file.path);
        }
    }
    let manifest = plan
        .build_manifest(&hashes, &compressed_sizes)
        .map_err(|error| eyre::eyre!(error.to_string()))?;
    let encoded = encode_manifest(&manifest).map_err(|error| eyre::eyre!(error.to_string()))?;
    let mut archive_hash = [0u8; 32];
    archive_hasher
        .squeeze(&mut archive_hash)
        .map_err(|error| eyre::eyre!("BLAKE3 failed: {error}"))?;
    Ok((manifest, encoded, archive_hash, compressed_sizes))
}

fn content_chunk_count(archive_size: u64) -> eyre::Result<u32> {
    if archive_size == 0 {
        return Ok(1);
    }
    u32::try_from(archive_size.div_ceil(CHUNK_SIZE as u64))
        .map_err(|_| eyre::eyre!("Archive is too large"))
}

fn suite(cipher: ContentCipher) -> CipherSuite {
    match cipher {
        ContentCipher::Chacha => CipherSuite::ChaCha20Poly1305,
        ContentCipher::Xchacha => CipherSuite::XChaCha20Poly1305,
    }
}

fn cipher_kind(suite: CipherSuite) -> ContentCipherKind {
    match suite {
        CipherSuite::ChaCha20Poly1305 => ContentCipherKind::ChaCha20Poly1305,
        CipherSuite::XChaCha20Poly1305 => ContentCipherKind::XChaCha20Poly1305,
    }
}

async fn upload_chunk(
    client: &Client,
    url: &str,
    upload_token: &str,
    body: Vec<u8>,
) -> eyre::Result<()> {
    let mut last_status = None;
    for attempt in 0..3 {
        match client
            .put(url)
            .header("X-Upload-Token", upload_token)
            .body(body.clone())
            .send()
            .await
        {
            Ok(response) if response.status().is_success() => return Ok(()),
            Ok(response) => {
                last_status = Some(response.status());
                if !(response.status().is_server_error()
                    || response.status() == StatusCode::TOO_MANY_REQUESTS)
                {
                    break;
                }
            }
            Err(error) => {
                if attempt == 2 {
                    return Err(error.into());
                }
            }
        }
        if attempt < 2 {
            tokio::time::sleep(Duration::from_secs(1 << attempt)).await;
        }
    }
    eyre::bail!("Chunk upload failed: {:?}", last_status)
}

pub async fn create_bundle(
    client: &Client,
    base_url: &str,
    options: CreateBundleOptions,
) -> eyre::Result<()> {
    let (kind, inputs, directories) = collect_inputs(&options.files)?;
    let total_uncompressed: u64 = inputs
        .iter()
        .try_fold(0u64, |sum, input| sum.checked_add(input.file.size))
        .ok_or_else(|| eyre::eyre!("Bundle size overflow"))?;
    if let Ok(stats_resp) = client
        .get(format!("{}/api/paste/stats", base_url))
        .send()
        .await
        && stats_resp.status().is_success()
        && let Ok(stats) =
            bitcode::decode::<mitsuzo_types::GetStatsResponse>(&stats_resp.bytes().await?)
        && total_uncompressed > stats.max_file_size
    {
        eyre::bail!(
            "Bundle is too large ({} bytes; server limit {} bytes)",
            total_uncompressed,
            stats.max_file_size
        );
    }

    let plan = BundlePlan::plan(
        kind,
        inputs.iter().map(|entry| entry.file.clone()).collect(),
        directories,
    )
    .map_err(|error| eyre::eyre!(error.to_string()))?;
    eprintln!(
        "{} {:.2} · {} files · {} solid blocks",
        "Input:".bright_black(),
        indicatif::HumanBytes(total_uncompressed),
        plan.files.len(),
        plan.blocks.len()
    );
    let (manifest, manifest_bytes, archive_hash, compressed_sizes) =
        prepare_bundle(&plan, &inputs)?;
    let manifest_hash = blake3_digest(&manifest_bytes).map_err(|error| eyre::eyre!(error))?;
    let content_key = zeroize::Zeroizing::new(
        mitsuzo_core::generate_content_key().map_err(|error| eyre::eyre!(error))?,
    );

    // Resolve optional recipient account.
    let recipient_profile = if let Some(to) = &options.to {
        let resp = client
            .get(format!("{}/api/account/{}", base_url, to))
            .send()
            .await?;
        if !resp.status().is_success() {
            eyre::bail!("Failed to look up account {}: {}", to, resp.status());
        }
        let profile: AccountProfileResponse = bitcode::decode(&resp.bytes().await?)?;
        if !account_id_matches_query(to, &profile.kid) {
            eyre::bail!("Server account profile does not match the requested recipient ID");
        }
        let xwing_public_key = fetch_xwing_key(client, base_url, &profile.kid).await?;
        eprintln!(
            "{} Encrypting to account {} (0x{})",
            "Recipient:".cyan().bold(),
            profile.name,
            super::hex(&profile.kid_prefix)
        );
        Some((profile, xwing_public_key))
    } else {
        None
    };

    let password = if recipient_profile.is_none() {
        let password = zeroize::Zeroizing::new(rpassword::prompt_password(format!(
            "{} ",
            "Enter password:".cyan().bold()
        ))?);
        let confirm = zeroize::Zeroizing::new(rpassword::prompt_password(format!(
            "{} ",
            "Confirm password:".cyan().bold()
        ))?);
        if password.as_str() != confirm.as_str() {
            eyre::bail!("Passwords do not match.");
        }
        Some(password)
    } else {
        None
    };

    let suite = suite(options.cipher);
    let cipher_kind = cipher_kind(suite);
    let mut nonce = vec![0u8; suite.nonce_len()];
    getrandom::fill(&mut nonce)?;
    let (salt, password_hash, key_envelope, recipient, recipient_pub, xwing_ciphertext) =
        if let Some((profile, xwing_public_key)) = recipient_profile.as_ref() {
            let (_shared, kem_ciphertext, env_nonce, sealed_cek) =
                seal_content_key_for_xwing(xwing_public_key, &content_key)
                    .map_err(|error| eyre::eyre!(error))?;
            (
                None,
                None,
                None,
                Some(RecipientEnvelope {
                    recipient_kid: profile.kid,
                    ephemeral_pub: [0u8; 32],
                    nonce: env_nonce,
                    sealed_cek,
                }),
                Some(profile.pubkey),
                Some(kem_ciphertext),
            )
        } else {
            let setup = encrypt_setup(password.as_ref().map_or("", |p| p.as_str()), &content_key)
                .map_err(|error| eyre::eyre!(error))?;
            (
                Some(setup.salt),
                Some(setup.password_hash),
                Some(KeyEnvelope {
                    wrap_nonce: setup.wrap_nonce,
                    wrapped_key: setup.wrapped_key,
                }),
                None,
                None,
                None,
            )
        };

    let encrypted_metadata =
        encrypt_metadata(&content_key, &manifest_bytes).map_err(|error| eyre::eyre!(error))?;
    let total_chunks = content_chunk_count(manifest.archive_size)?;
    let archive_size_usize = usize::try_from(manifest.archive_size)
        .map_err(|_| eyre::eyre!("Archive size does not fit in memory address space"))?;
    let commitment_len = v2_commitment_ciphertext_len(6) as u64;
    let ciphertext_size = (get_ciphertext_size(archive_size_usize) as u64)
        .checked_add(commitment_len)
        .ok_or_else(|| eyre::eyre!("Ciphertext size overflow"))?;
    let request = CreatePasteV2Request {
        protocol_version: PROTOCOL_VERSION_ENCRYPTED_BUNDLE,
        cipher: suite,
        nonce: nonce.clone(),
        salt,
        password_hash,
        key: key_envelope,
        try_count: if recipient.is_some() {
            None
        } else {
            Some(options.try_count)
        },
        ttl_seconds: Some(options.ttl),
        allow_download: true,
        burn_after_read: options.burn_after_read,
        burn_receipt_hash: if options.burn_after_read {
            compute_burn_receipt(&content_key)
        } else {
            [0u8; 32]
        },
        recipient,
        recipient_pub,
        xwing_ciphertext,
        total_chunks,
        ciphertext_size,
        encrypted_metadata,
    };

    let init_response = client
        .post(format!("{}/api/paste", base_url))
        .body(encode_v2_create(&request))
        .send()
        .await?;
    if !init_response.status().is_success() {
        eyre::bail!("Failed to initialize paste: {}", init_response.status());
    }
    let init: InitPasteResponse = bitcode::decode(&init_response.bytes().await?)?;
    let paste_id = init.id;
    let upload_token = base64::engine::general_purpose::STANDARD.encode(init.upload_token);
    let expected_commitment_len = v2_commitment_ciphertext_len(paste_id.len());
    if expected_commitment_len != commitment_len as usize {
        eyre::bail!("Server returned an unexpected paste ID length");
    }

    // Second pass: re-read files block by block, compress, encrypt as
    // independent 64 KiB content chunks, and stream 16 MiB transport chunks.
    let mut encoder = ContentStreamEncoder::new(cipher_kind, &content_key, &nonce)
        .map_err(|error| eyre::eyre!(error))?;
    let mut reader = RangeReader::new(&inputs);
    let mut pending: Vec<u8> = Vec::with_capacity(UPLOAD_CHUNK_SIZE + CHUNK_SIZE + 64);
    let mut uploaded_chunks = 0u32;
    let mut uploaded_ciphertext_bytes = 0u64;
    for (block_index, block) in plan.blocks.iter().enumerate() {
        let block_plan: &BlockPlan = block;
        let mut raw = vec![0u8; block_plan.uncompressed_size as usize];
        for segment in &block_plan.segments {
            let start = segment.block_offset as usize;
            let end = start + segment.length as usize;
            reader.read_range(
                segment.file_index,
                segment.file_offset,
                &mut raw[start..end],
            )?;
        }
        let compressed = compress_block(&raw, block_plan.compression, block_plan.uncompressed_size)
            .map_err(|error| eyre::eyre!(error.to_string()))?;
        if compressed.len() != compressed_sizes[block_index] as usize
            || compressed_sizes[block_index] != manifest.blocks[block_index].compressed_size
        {
            eyre::bail!("Compression output changed between passes");
        }
        encoder
            .push(&compressed, &mut pending)
            .map_err(|error| eyre::eyre!(error))?;
        while pending.len() >= UPLOAD_CHUNK_SIZE {
            let rest = pending.split_off(UPLOAD_CHUNK_SIZE);
            let batch = std::mem::replace(&mut pending, rest);
            uploaded_ciphertext_bytes += batch.len() as u64;
            let url = format!(
                "{}/api/paste/{}/chunk/{}",
                base_url, paste_id, uploaded_chunks
            );
            upload_chunk(client, &url, &upload_token, batch).await?;
            uploaded_chunks += 1;
        }
    }
    let data_chunks = encoder
        .finish(&mut pending)
        .map_err(|error| eyre::eyre!(error))?;
    if data_chunks != total_chunks {
        eyre::bail!("Content chunk count changed between passes");
    }
    let data_cipher_bytes = uploaded_ciphertext_bytes + pending.len() as u64;
    let expected_data_cipher_bytes = get_ciphertext_size(archive_size_usize) as u64;
    if data_cipher_bytes != expected_data_cipher_bytes {
        eyre::bail!("Encrypted data size changed between passes");
    }
    let commitment_context = V2CommitmentContext {
        paste_id: &paste_id,
        total_chunks,
        archive_len: manifest.archive_size,
        manifest_hash: &manifest_hash,
    };
    let before_commitment = pending.len();
    encrypt_v2_commitment(
        cipher_kind,
        &content_key,
        &nonce,
        commitment_context,
        &archive_hash,
        &mut pending,
    )
    .map_err(|error| eyre::eyre!(error))?;
    let commitment_bytes = (pending.len() - before_commitment) as u64;
    if commitment_bytes != commitment_len {
        eyre::bail!("Commitment size mismatch");
    }
    if data_cipher_bytes + commitment_bytes != ciphertext_size {
        eyre::bail!("Ciphertext size changed between passes");
    }
    if !pending.is_empty() {
        uploaded_ciphertext_bytes += pending.len() as u64;
        let url = format!(
            "{}/api/paste/{}/chunk/{}",
            base_url, paste_id, uploaded_chunks
        );
        upload_chunk(client, &url, &upload_token, std::mem::take(&mut pending)).await?;
        uploaded_chunks += 1;
    }
    if uploaded_ciphertext_bytes != ciphertext_size {
        eyre::bail!("Uploaded ciphertext size mismatch");
    }
    let expected_upload_chunks = ciphertext_size.div_ceil(UPLOAD_CHUNK_SIZE as u64);
    if u64::from(uploaded_chunks) != expected_upload_chunks {
        eyre::bail!("Uploaded chunk count mismatch");
    }
    let complete = client
        .post(format!("{}/api/paste/{}/complete", base_url, paste_id))
        .header("X-Upload-Token", &upload_token)
        .send()
        .await?;
    if !complete.status().is_success() {
        eyre::bail!("Failed to complete paste: {}", complete.status());
    }
    println!(
        "{} Paste created with ID: {}",
        "✓".green().bold(),
        paste_id.yellow().bold()
    );
    drop(password);
    Ok(())
}

async fn read_frame_from_stream(
    mut stream: HttpByteStream,
) -> eyre::Result<(Vec<u8>, Vec<u8>, HttpByteStream)> {
    let mut buffer = Vec::new();
    let mut frame_len: Option<usize> = None;
    loop {
        if frame_len.is_none() && buffer.len() >= 4 {
            let len = u32::from_le_bytes([buffer[0], buffer[1], buffer[2], buffer[3]]) as usize;
            let total = 4usize
                .checked_add(len)
                .ok_or_else(|| eyre::eyre!("Invalid frame length"))?;
            if total > 64 * 1024 * 1024 {
                eyre::bail!("Paste metadata frame is too large");
            }
            frame_len = Some(total);
        }
        if let Some(total) = frame_len
            && buffer.len() >= total
        {
            let leftover = buffer.split_off(total);
            return Ok((buffer, leftover, stream));
        }
        match stream.next().await {
            Some(Ok(chunk)) => buffer.extend_from_slice(&chunk),
            Some(Err(error)) => return Err(error.into()),
            None => eyre::bail!("Truncated paste metadata frame"),
        }
    }
}

fn open_v2_cek(header: &GetPasteV2Header, access: V2KeyAccess) -> eyre::Result<[u8; 32]> {
    if let Some(kek) = access.password_kek {
        let envelope = header
            .key
            .as_ref()
            .ok_or_else(|| eyre::eyre!("Missing wrapped content key"))?;
        let key = unwrap_content_key(&envelope.wrapped_key, &envelope.wrap_nonce, &kek)
            .map_err(|error| eyre::eyre!("Wrong password or key: {error}"))?;
        return Ok(key);
    }
    let recipient = access
        .recipient
        .ok_or_else(|| eyre::eyre!("Missing recipient key material"))?;
    let envelope = header
        .recipient
        .clone()
        .ok_or_else(|| eyre::eyre!("Missing recipient envelope"))?;
    let result = if let Some(kem_ciphertext) = header.xwing_ciphertext.as_ref() {
        if recipient.recipient_kid == Some(recipient.xwing_kid) {
            open_content_key_for_xwing_account(
                &recipient.scalar,
                kem_ciphertext,
                &envelope.nonce,
                &envelope.sealed_cek,
            )
        } else {
            open_content_key_for_legacy_xwing(
                &recipient.scalar,
                kem_ciphertext,
                &envelope.nonce,
                &envelope.sealed_cek,
            )
        }
    } else {
        open_content_key_for_recipient(
            &recipient.scalar,
            &envelope.ephemeral_pub,
            &envelope.nonce,
            &envelope.sealed_cek,
        )
    };
    result.map_err(|error| eyre::eyre!("Failed to open content key: {error}"))
}

fn open_manifest(
    header: &GetPasteV2Header,
    cek: &[u8; 32],
) -> eyre::Result<(BundleManifest, [u8; 32])> {
    let plaintext = decrypt_metadata(cek, &header.encrypted_metadata)
        .map_err(|error| eyre::eyre!("Failed to decrypt metadata: {error}"))?;
    let manifest = decode_manifest(&plaintext).map_err(|error| eyre::eyre!(error.to_string()))?;
    validate_manifest(&manifest).map_err(|error| eyre::eyre!(error.to_string()))?;
    let encoded = encode_manifest(&manifest).map_err(|error| eyre::eyre!(error.to_string()))?;
    let manifest_hash = blake3_digest(&encoded).map_err(|error| eyre::eyre!(error))?;
    let expected_chunks = content_chunk_count(manifest.archive_size)?;
    if expected_chunks != header.total_chunks {
        eyre::bail!("Metadata chunk count does not match header");
    }
    let archive_size =
        usize::try_from(manifest.archive_size).map_err(|_| eyre::eyre!("Archive too large"))?;
    let commitment_len = if header.protocol_version == PROTOCOL_VERSION_CAPSULE {
        CAPSULE_COMMITMENT_RECORD_LEN as u64
    } else {
        v2_commitment_ciphertext_len(header.id.len()) as u64
    };
    let expected_ciphertext_size = (get_ciphertext_size(archive_size) as u64)
        .checked_add(commitment_len)
        .ok_or_else(|| eyre::eyre!("Ciphertext size overflow"))?;
    if expected_ciphertext_size != header.ciphertext_size {
        eyre::bail!("Metadata length does not match header ciphertext size");
    }
    Ok((manifest, manifest_hash))
}

fn print_manifest_tree(header: &GetPasteV2Header, manifest: &BundleManifest) {
    println!(
        "{} {} · {} files · {} blocks · {}",
        "Bundle:".cyan().bold(),
        header.id.yellow(),
        manifest.files.len(),
        manifest.blocks.len(),
        indicatif::HumanBytes(manifest.total_uncompressed_size)
    );
    for directory in &manifest.directories {
        println!("  {}/", directory.bright_black());
    }
    for file in &manifest.files {
        println!(
            "  {}  ({}, {})",
            file.path,
            indicatif::HumanBytes(file.size),
            file.content_type
        );
    }
}

fn safe_output_path(root: &Path, bundle_path: &str) -> eyre::Result<PathBuf> {
    validate_bundle_path(bundle_path)?;
    let mut path = root.to_path_buf();
    for component in bundle_path.split('/') {
        path.push(component);
    }
    Ok(path)
}

fn validate_bundle_path(path: &str) -> eyre::Result<()> {
    mitsuzo_bundle::validate_path(path).map_err(|error| eyre::eyre!(error.to_string()))
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempPath {
    path: PathBuf,
    directory: bool,
}

impl TempPath {
    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempPath {
    fn drop(&mut self) {
        let result = if self.directory {
            std::fs::remove_dir_all(&self.path)
        } else {
            std::fs::remove_file(&self.path)
        };
        let _ = result;
    }
}

fn temp_candidate(parent: &Path, label: &str) -> PathBuf {
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    parent.join(format!(
        ".mitsuzo-{label}-{}-{nanos}-{counter}.tmp",
        std::process::id()
    ))
}

fn create_temp_file_in(parent: &Path, label: &str) -> eyre::Result<(TempPath, File)> {
    std::fs::create_dir_all(parent)?;
    for _ in 0..100 {
        let path = temp_candidate(parent, label);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(file) => {
                return Ok((
                    TempPath {
                        path,
                        directory: false,
                    },
                    file,
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    eyre::bail!("Failed to allocate a temporary output file")
}

fn create_temp_dir_in(parent: &Path, label: &str) -> eyre::Result<TempPath> {
    std::fs::create_dir_all(parent)?;
    for _ in 0..100 {
        let path = temp_candidate(parent, label);
        match std::fs::create_dir(&path) {
            Ok(()) => {
                return Ok(TempPath {
                    path,
                    directory: true,
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    eyre::bail!("Failed to allocate a temporary output directory")
}

fn open_new_output_file(path: &Path) -> eyre::Result<File> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            eyre::eyre!(
                "Refusing to overwrite existing file '{}'; choose another output path",
                path.display()
            )
        } else {
            eyre::eyre!("Failed to create '{}': {}", path.display(), error)
        }
    })
}

fn refuse_overwrite(path: &Path) -> eyre::Report {
    eyre::eyre!(
        "Refusing to overwrite existing file '{}'; choose another output path",
        path.display()
    )
}

/// Publish a fully validated temporary file without overwriting an existing
/// destination. The temporary source is removed by its `TempPath` guard.
fn publish_temp_file(source: &Path, target: &Path) -> eyre::Result<()> {
    if target.exists() {
        return Err(refuse_overwrite(target));
    }
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::hard_link(source, target) {
        Ok(()) => return Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(refuse_overwrite(target));
        }
        Err(_) => {}
    }
    let mut input = File::open(source)?;
    let mut output = open_new_output_file(target)?;
    if let Err(error) = std::io::copy(&mut input, &mut output).and_then(|_| output.sync_all()) {
        drop(output);
        let _ = std::fs::remove_file(target);
        return Err(error.into());
    }
    Ok(())
}

/// Publish a validated temporary bundle directory. New destinations are
/// atomically renamed; existing directories receive files only after a full
/// no-overwrite preflight, with partial publications cleaned up on failure.
fn publish_temp_bundle(
    temp_root: &Path,
    target_root: &Path,
    manifest: &BundleManifest,
) -> eyre::Result<()> {
    if target_root.exists() && !target_root.is_dir() {
        return Err(refuse_overwrite(target_root));
    }
    if !target_root.exists() {
        if let Some(parent) = target_root.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        match std::fs::rename(temp_root, target_root) {
            Ok(()) => return Ok(()),
            Err(error) => {
                if !target_root.is_dir() {
                    return Err(error.into());
                }
            }
        }
    }
    for file in &manifest.files {
        let target = safe_output_path(target_root, &file.path)?;
        if target.exists() {
            return Err(refuse_overwrite(&target));
        }
        let mut ancestor = target.parent();
        while let Some(directory) = ancestor {
            if directory == target_root {
                break;
            }
            if directory.exists() && !directory.is_dir() {
                eyre::bail!(
                    "Cannot extract '{}': parent '{}' is not a directory",
                    file.path,
                    directory.display()
                );
            }
            ancestor = directory.parent();
        }
    }
    for directory in &manifest.directories {
        let target = safe_output_path(target_root, directory)?;
        if target.exists() && !target.is_dir() {
            eyre::bail!(
                "Cannot extract directory '{}': a non-directory already exists",
                directory
            );
        }
    }
    let mut published: Vec<PathBuf> = Vec::new();
    let result = (|| -> eyre::Result<()> {
        for directory in &manifest.directories {
            std::fs::create_dir_all(safe_output_path(target_root, directory)?)?;
        }
        for file in &manifest.files {
            let source = safe_output_path(temp_root, &file.path)?;
            let target = safe_output_path(target_root, &file.path)?;
            publish_temp_file(&source, &target)?;
            published.push(target);
        }
        Ok(())
    })();
    if let Err(error) = result {
        for path in published.iter().rev() {
            let _ = std::fs::remove_file(path);
        }
        return Err(error);
    }
    Ok(())
}

enum OutputSink {
    File(File),
}

impl OutputSink {
    fn write_all(&mut self, data: &[u8]) -> eyre::Result<()> {
        match self {
            Self::File(file) => {
                file.write_all(data)?;
                Ok(())
            }
        }
    }

    fn finish(self) -> eyre::Result<()> {
        match self {
            Self::File(file) => {
                file.sync_all()?;
                Ok(())
            }
        }
    }
}

fn resolve_single_output(
    output: Option<&str>,
    kind: BundleKind,
    file_selected: bool,
    basename: &str,
) -> Option<PathBuf> {
    let wants_stdout =
        output == Some("-") || (output.is_none() && kind == BundleKind::Text && !file_selected);
    if wants_stdout {
        return None;
    }
    let target = match output {
        Some(path) => {
            let path = PathBuf::from(path);
            if path.is_dir() {
                path.join(basename)
            } else {
                path
            }
        }
        None => PathBuf::from(basename),
    };
    Some(target)
}

fn print_extract_summary(target: &str) {
    println!("{} Extracted to {}", "✓".green().bold(), target.yellow());
}

#[allow(clippy::too_many_arguments)]
async fn pump_v2_payload(
    stream: HttpByteStream,
    leftover: Vec<u8>,
    header: &GetPasteV2Header,
    manifest: &BundleManifest,
    manifest_hash: &[u8; 32],
    cek: &[u8; 32],
    options: &GetOptions,
    client: &Client,
    base_url: &str,
    target_id: &str,
) -> eyre::Result<()> {
    let cipher = cipher_kind(header.cipher);
    let mut decoder = ContentStreamDecoder::new(
        cipher,
        cek,
        &header.nonce,
        header.total_chunks,
        manifest.archive_size,
    )
    .map_err(|error| eyre::eyre!(error))?;
    let archive_size =
        usize::try_from(manifest.archive_size).map_err(|_| eyre::eyre!("Archive too large"))?;
    let data_cipher_len = get_ciphertext_size(archive_size) as u64;
    let commitment_len = if header.protocol_version == PROTOCOL_VERSION_CAPSULE {
        CAPSULE_COMMITMENT_RECORD_LEN
    } else {
        v2_commitment_ciphertext_len(header.id.len())
    };
    let expected_total = data_cipher_len
        .checked_add(commitment_len as u64)
        .ok_or_else(|| eyre::eyre!("Ciphertext size overflow"))?;
    if header.ciphertext_size != expected_total {
        eyre::bail!("Header ciphertext size is inconsistent");
    }
    if header.id != target_id {
        eyre::bail!("Frame paste ID does not match requested paste");
    }

    let single_selection = if let Some(requested) = options.file.as_deref() {
        Some(
            manifest
                .files
                .iter()
                .position(|file| file.path == requested)
                .ok_or_else(|| eyre::eyre!("File '{requested}' is not in this bundle"))?,
        )
    } else if manifest.kind == BundleKind::Text || manifest.files.len() == 1 {
        Some(0)
    } else {
        None
    };

    let mut single_temp: Option<TempPath> = None;
    let mut single_sink: Option<OutputSink> = None;
    let mut single_target_path: Option<PathBuf> = None;
    let mut single_to_stdout = false;
    let mut whole_temp: Option<TempPath> = None;
    let mut whole_target_root: Option<PathBuf> = None;
    let mut whole_active: Option<(usize, OutputSink)> = None;
    let single_target: String;

    if let Some(index) = single_selection {
        let file = &manifest.files[index];
        let basename = file
            .path
            .rsplit('/')
            .next()
            .ok_or_else(|| eyre::eyre!("Invalid file path"))?;
        let target = resolve_single_output(
            options.output.as_deref(),
            manifest.kind,
            options.file.is_some(),
            basename,
        );
        if let Some(target) = target {
            if target.exists() {
                return Err(refuse_overwrite(&target));
            }
            let parent = target
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let (temp, handle) = create_temp_file_in(parent, "file")?;
            single_temp = Some(temp);
            single_sink = Some(OutputSink::File(handle));
            single_target_path = Some(target.clone());
            single_target = target.display().to_string();
        } else {
            let (temp, handle) = create_temp_file_in(&std::env::temp_dir(), "stdout")?;
            single_temp = Some(temp);
            single_sink = Some(OutputSink::File(handle));
            single_to_stdout = true;
            single_target = "stdout".to_string();
        }
    } else {
        let root = match options.output.as_deref() {
            Some("-") => eyre::bail!("Cannot export multiple files to stdout"),
            Some(path) => PathBuf::from(path),
            None => PathBuf::from(format!("paste_{target_id}")),
        };
        if root.exists() && !root.is_dir() {
            return Err(refuse_overwrite(&root));
        }
        let parent = root
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let temp = create_temp_dir_in(parent, "export")?;
        whole_temp = Some(temp);
        whole_target_root = Some(root.clone());
        single_target = root.display().to_string();
    }

    let selected_path = single_selection.map(|index| manifest.files[index].path.as_str());
    let mut extractor = ArchiveExtractor::new(manifest, selected_path)
        .map_err(|error| eyre::eyre!(error.to_string()))?;
    let mut data_remaining = data_cipher_len;
    let mut commitment = Vec::with_capacity(commitment_len);
    let mut plaintext = Vec::new();
    let mut received = 0u64;
    let mut error_after_partial: Option<eyre::Report> = None;

    {
        let mut on_chunk = |chunk: ExtractedChunk<'_>| -> Result<(), mitsuzo_bundle::BundleError> {
            if let Some(sink) = single_sink.as_mut() {
                sink.write_all(chunk.data)
                    .map_err(|error| mitsuzo_bundle::BundleError::Io(error.to_string()))?;
            } else {
                if whole_active.as_ref().map(|(index, _)| *index) != Some(chunk.file_index) {
                    if let Some((_, previous)) = whole_active.take() {
                        previous
                            .finish()
                            .map_err(|error| mitsuzo_bundle::BundleError::Io(error.to_string()))?;
                    }
                    let temp_root = whole_temp
                        .as_ref()
                        .expect("whole export temp directory")
                        .path();
                    let target =
                        safe_output_path(temp_root, &manifest.files[chunk.file_index].path)
                            .map_err(|error| mitsuzo_bundle::BundleError::Io(error.to_string()))?;
                    let sink = OutputSink::File(
                        open_new_output_file(&target)
                            .map_err(|error| mitsuzo_bundle::BundleError::Io(error.to_string()))?,
                    );
                    whole_active = Some((chunk.file_index, sink));
                }
                if let Some((_, sink)) = whole_active.as_mut() {
                    sink.write_all(chunk.data)
                        .map_err(|error| mitsuzo_bundle::BundleError::Io(error.to_string()))?;
                }
            }
            Ok(())
        };

        let mut consume = |bytes: &[u8]| -> eyre::Result<()> {
            received = received
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| eyre::eyre!("Response size overflow"))?;
            let mut rest = bytes;
            if data_remaining > 0 {
                let take = (data_remaining as usize).min(rest.len());
                decoder
                    .push(&rest[..take], &mut plaintext)
                    .map_err(|error| eyre::eyre!(error))?;
                if !plaintext.is_empty() {
                    extractor
                        .feed(&plaintext, &mut on_chunk)
                        .map_err(|error| eyre::eyre!(error.to_string()))?;
                    plaintext.clear();
                }
                data_remaining -= take as u64;
                rest = &rest[take..];
            }
            if !rest.is_empty() {
                if commitment.len() + rest.len() > commitment_len {
                    eyre::bail!("Received trailing ciphertext after commitment");
                }
                commitment.extend_from_slice(rest);
            }
            Ok(())
        };

        let result: eyre::Result<()> = async {
            consume(&leftover)?;
            let mut stream = stream;
            while let Some(chunk) = stream.next().await {
                let chunk = chunk?;
                consume(&chunk)?;
            }
            Ok(())
        }
        .await;
        if let Err(error) = result {
            error_after_partial = Some(error);
        }
    }

    if let Some(error) = error_after_partial {
        return Err(error);
    }
    let verification: eyre::Result<()> = (|| {
        if received != expected_total || data_remaining != 0 || commitment.len() != commitment_len {
            eyre::bail!("Ciphertext was truncated or had the wrong length");
        }
        decoder.finish().map_err(|error| eyre::eyre!(error))?;
        let committed_archive_hash = if header.protocol_version == PROTOCOL_VERSION_CAPSULE {
            let verified =
                mitsuzo_capsule::verify_online_capsule_commitment(header, &commitment, cek)
                    .map_err(|error| eyre::eyre!(error))?;
            verified.archive_hash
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
            .map_err(|error| eyre::eyre!(error))?
        };
        let summary = extractor
            .finish()
            .map_err(|error| eyre::eyre!(error.to_string()))?;
        if summary.archive_hash != committed_archive_hash {
            eyre::bail!("Archive hash does not match authenticated commitment");
        }
        Ok(())
    })();
    if let Err(error) = verification {
        if let Some((_, sink)) = whole_active.take() {
            let _ = sink.finish();
        }
        return Err(error);
    }

    // Finish temporary outputs, then publish only after the final commitment
    // has authenticated the metadata, archive hash, and every file hash.
    if let Some(sink) = single_sink.take() {
        sink.finish()?;
    }
    if let Some((_, sink)) = whole_active.take() {
        sink.finish()?;
    }
    if single_selection.is_none() {
        let temp_root = whole_temp
            .as_ref()
            .expect("whole export temp directory")
            .path();
        for file in &manifest.files {
            if file.size != 0 {
                continue;
            }
            let target = safe_output_path(temp_root, &file.path)?;
            open_new_output_file(&target)?;
        }
    }

    match single_selection {
        Some(_) => {
            let temp = single_temp
                .as_ref()
                .expect("single output temp file")
                .path();
            if single_to_stdout {
                let mut input = File::open(temp)?;
                let mut stdout = std::io::stdout().lock();
                std::io::copy(&mut input, &mut stdout)?;
                stdout.flush()?;
            } else {
                let target = single_target_path
                    .as_ref()
                    .expect("single output target path");
                publish_temp_file(temp, target)?;
            }
        }
        None => {
            let temp = whole_temp
                .as_ref()
                .expect("whole export temp directory")
                .path();
            let root = whole_target_root
                .as_ref()
                .expect("whole export target directory");
            publish_temp_bundle(temp, root, manifest)?;
        }
    }
    print_extract_summary(&single_target);

    if header.burn_after_read {
        let receipt = compute_burn_receipt(cek);
        let response = client
            .post(format!("{}/api/paste/{}/burn", base_url, target_id))
            .body(receipt.to_vec())
            .send()
            .await?;
        match response.status() {
            status if status.is_success() => {
                eprintln!("{} Paste burned after reading", "✓".green().bold());
            }
            StatusCode::GONE | StatusCode::NOT_FOUND => {}
            status => {
                eyre::bail!("Output written, but paste deletion was not confirmed (HTTP {status})")
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_v2_frame(
    header: GetPasteV2Header,
    leftover: Vec<u8>,
    stream: HttpByteStream,
    access: V2KeyAccess,
    options: &GetOptions,
    client: &Client,
    base_url: &str,
    target_id: &str,
) -> eyre::Result<()> {
    if header.id != target_id {
        eyre::bail!("Frame paste ID does not match requested paste");
    }
    let cek = open_v2_cek(&header, access)?;
    let (manifest, manifest_hash) = open_manifest(&header, &cek)?;
    if options.list {
        print_manifest_tree(&header, &manifest);
        return Ok(());
    }
    pump_v2_payload(
        stream,
        leftover,
        &header,
        &manifest,
        &manifest_hash,
        &cek,
        options,
        client,
        base_url,
        target_id,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_legacy_frame(
    frame_bytes: Vec<u8>,
    leftover: Vec<u8>,
    mut stream: HttpByteStream,
    access: V2KeyAccess,
    options: &GetOptions,
    client: &Client,
    base_url: &str,
    target_id: &str,
) -> eyre::Result<()> {
    let mut body = frame_bytes;
    body.extend_from_slice(&leftover);
    while let Some(chunk) = stream.next().await {
        body.extend_from_slice(&chunk?);
    }
    let (meta, xnonce, xwing_ciphertext, ciphertext, blake3_integrity) =
        split_versioned_paste_frame(&body)
            .ok()
            .and_then(|frame| match frame {
                VersionedPasteFrame::Legacy {
                    header,
                    xchacha_nonce,
                    xwing_ciphertext,
                    ciphertext,
                    blake3_integrity,
                } => Some((
                    header,
                    xchacha_nonce,
                    xwing_ciphertext,
                    ciphertext.to_vec(),
                    blake3_integrity,
                )),
                VersionedPasteFrame::V2 { .. } | VersionedPasteFrame::Capsule { .. } => None,
            })
            .ok_or_else(|| eyre::eyre!("Invalid legacy paste frame"))?;
    if options.list {
        println!(
            "{} {} · {} · {}",
            "Paste:".cyan().bold(),
            target_id.yellow(),
            indicatif::HumanBytes(meta.total_size),
            if meta.data_type == DataType::Text {
                "text"
            } else {
                "file"
            }
        );
        return Ok(());
    }
    let ek = if let Some(kek) = access.password_kek {
        match &meta.key {
            Some(envelope) => unwrap_content_key(&envelope.wrapped_key, &envelope.wrap_nonce, &kek)
                .map_err(|error| eyre::eyre!("Key unwrap failed: {error}"))?,
            None => kek,
        }
    } else if let Some(recipient) = access.recipient {
        let envelope = meta
            .recipient
            .as_ref()
            .ok_or_else(|| eyre::eyre!("Missing recipient envelope"))?;
        if let Some(kem_ciphertext) = xwing_ciphertext.as_deref() {
            if recipient.recipient_kid == Some(recipient.xwing_kid) {
                open_content_key_for_xwing_account(
                    &recipient.scalar,
                    kem_ciphertext,
                    &envelope.nonce,
                    &envelope.sealed_cek,
                )
                .map_err(|error| eyre::eyre!("Failed to open content key: {error}"))?
            } else {
                open_content_key_for_legacy_xwing(
                    &recipient.scalar,
                    kem_ciphertext,
                    &envelope.nonce,
                    &envelope.sealed_cek,
                )
                .map_err(|error| eyre::eyre!("Failed to open content key: {error}"))?
            }
        } else {
            open_content_key_for_recipient(
                &recipient.scalar,
                &envelope.ephemeral_pub,
                &envelope.nonce,
                &envelope.sealed_cek,
            )
            .map_err(|error| eyre::eyre!("Failed to open content key: {error}"))?
        }
    } else {
        eyre::bail!("Missing key material")
    };
    finish_decrypt(
        client,
        base_url,
        target_id,
        (&meta, xnonce, blake3_integrity),
        ek,
        ciphertext,
        &options.output,
    )
    .await
}

async fn process_response(
    client: &Client,
    base_url: &str,
    target_id: &str,
    response: reqwest::Response,
    access: V2KeyAccess,
    options: &GetOptions,
) -> eyre::Result<()> {
    if !response.status().is_success() {
        if response.status() == StatusCode::UNAUTHORIZED {
            eprintln!("{} Wrong password.", "Error:".red().bold());
            return Ok(());
        }
        eyre::bail!("Failed to fetch paste: {}", response.status());
    }
    let stream: HttpByteStream = Box::pin(response.bytes_stream());
    let (frame_bytes, leftover, stream) = read_frame_from_stream(stream).await?;
    match split_versioned_paste_frame(&frame_bytes) {
        Ok(VersionedPasteFrame::V2 { header, .. })
        | Ok(VersionedPasteFrame::Capsule { header, .. }) => {
            handle_v2_frame(
                header, leftover, stream, access, options, client, base_url, target_id,
            )
            .await
        }
        Ok(VersionedPasteFrame::Legacy { .. }) => {
            handle_legacy_frame(
                frame_bytes,
                leftover,
                stream,
                access,
                options,
                client,
                base_url,
                target_id,
            )
            .await
        }
        Err(error) => Err(eyre::eyre!("Invalid paste frame: {error}")),
    }
}

pub async fn download_v2_password(
    client: &Client,
    base_url: &str,
    id: &str,
    kek: [u8; 32],
    password_hash_b64: &str,
    options: &GetOptions,
) -> eyre::Result<()> {
    let response = client
        .get(format!("{}/api/paste/{}/data", base_url, id))
        .header("X-Password-Hash", password_hash_b64)
        .send()
        .await?;
    process_response(
        client,
        base_url,
        id,
        response,
        V2KeyAccess {
            password_kek: Some(kek),
            recipient: None,
        },
        options,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn account_fetch_after_proof(
    client: &Client,
    base_url: &str,
    id: &str,
    proof: &str,
    scalar: [u8; 32],
    recipient_kid: Option<[u8; 32]>,
    xwing_kid: [u8; 32],
    options: &GetOptions,
) -> eyre::Result<()> {
    let response = client
        .get(format!("{}/api/paste/{}/data", base_url, id))
        .header("X-Account-Proof", proof)
        .send()
        .await?;
    process_response(
        client,
        base_url,
        id,
        response,
        V2KeyAccess {
            password_kek: None,
            recipient: Some(RecipientAccess {
                scalar,
                recipient_kid,
                xwing_kid,
            }),
        },
        options,
    )
    .await
}

// Exposed helpers retained for compatibility with existing call sites.
pub async fn account_paste_get_entry(
    client: &Client,
    base_url: &str,
    id: &str,
    recipient: Option<&mitsuzo_types::PasteRecipientInfo>,
    options: &GetOptions,
) -> eyre::Result<()> {
    let recipient_kid = recipient.map(|info| info.kid);
    let password = zeroize::Zeroizing::new(rpassword::prompt_password(format!(
        "{} ",
        "Account password:".cyan().bold()
    ))?);
    let (scalar, _pubkey, legacy_kid, xwing_kid) = super::unlock_account(&password)?;
    if let Some(info) = recipient
        && info.kid != legacy_kid
        && info.kid != xwing_kid
    {
        let name = info.name.as_deref().unwrap_or("an unknown account");
        eprintln!(
            "{} This paste is encrypted to {} (0x{}). Your account is 0x{} — you are not the recipient.",
            "Error:".red().bold(),
            name,
            super::hex(&info.kid_prefix),
            super::hex(&xwing_kid[..20]),
        );
        return Ok(());
    }
    let challenge_resp = client
        .get(format!("{}/api/paste/{}/challenge", base_url, id))
        .send()
        .await?;
    let status = challenge_resp.status();
    let body = challenge_resp.bytes().await?;
    if !status.is_success() {
        eprintln!(
            "{} Failed to fetch challenge: {}",
            "Error:".red().bold(),
            status
        );
        return Ok(());
    }
    let challenge: mitsuzo_types::RecipientAuthChallenge = bitcode::decode(&body)?;
    let response_nonce = mitsuzo_core::open_challenge(
        &scalar,
        &challenge.challenge.ephemeral_pub,
        &challenge.challenge.nonce,
        &challenge.challenge.sealed,
    )
    .map_err(|_| eyre::eyre!("Failed to solve account challenge — wrong account password?"))?;
    let proof_kid = recipient_kid.unwrap_or(xwing_kid);
    let proof = format!(
        "{}:{}",
        super::hex(&proof_kid[..20]),
        base64::engine::general_purpose::STANDARD.encode(response_nonce)
    );
    account_fetch_after_proof(
        client,
        base_url,
        id,
        &proof,
        scalar,
        recipient_kid,
        xwing_kid,
        options,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mitsuzo-bundle-cli-{name}-{}-{}",
            std::process::id(),
            temp_candidate(Path::new("."), name)
                .file_name()
                .unwrap()
                .to_string_lossy()
        ));
        std::fs::create_dir_all(&dir).expect("create test dir");
        dir
    }

    #[test]
    fn publish_temp_file_preserves_no_overwrite_and_cleans_temp() {
        let dir = test_dir("no-overwrite");
        let source_path = dir.join("temp.bin");
        std::fs::write(&source_path, b"new contents").expect("write source");
        let temp = TempPath {
            path: source_path.clone(),
            directory: false,
        };
        let target = dir.join("target.bin");
        std::fs::write(&target, b"existing").expect("write existing");
        let error = publish_temp_file(temp.path(), &target).expect_err("must refuse overwrite");
        assert!(error.to_string().contains("Refusing to overwrite"));
        assert_eq!(std::fs::read(&target).expect("read existing"), b"existing");
        drop(temp);
        assert!(!source_path.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn publish_temp_file_creates_new_target_from_temp() {
        let dir = test_dir("publish-new");
        let source_path = dir.join("temp.bin");
        std::fs::write(&source_path, b"validated contents").expect("write source");
        let temp = TempPath {
            path: source_path.clone(),
            directory: false,
        };
        let target = dir.join("nested").join("target.bin");
        publish_temp_file(temp.path(), &target).expect("publish");
        assert_eq!(
            std::fs::read(&target).expect("read target"),
            b"validated contents"
        );
        drop(temp);
        assert!(!source_path.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn publish_temp_bundle_refuses_conflicts_without_partial_writes() {
        let dir = test_dir("bundle-conflict");
        let temp_root = dir.join("temp-bundle");
        let target_root = dir.join("target-bundle");
        let manifest = BundleManifest {
            version: mitsuzo_bundle::BUNDLE_FORMAT_VERSION,
            kind: BundleKind::Files,
            directories: vec!["empty".into()],
            files: vec![mitsuzo_bundle::BundleFile {
                path: "a.txt".into(),
                size: 3,
                hash: mitsuzo_core::blake3_digest(b"one").expect("hash"),
                content_type: "text/plain".into(),
                extents: Vec::new(),
            }],
            blocks: Vec::new(),
            total_uncompressed_size: 3,
            archive_size: 0,
        };
        std::fs::create_dir_all(temp_root.join("empty")).expect("temp dirs");
        std::fs::write(temp_root.join("a.txt"), b"one").expect("temp file");
        std::fs::create_dir_all(&target_root).expect("target dir");
        std::fs::write(target_root.join("a.txt"), b"existing").expect("existing file");
        let error = publish_temp_bundle(&temp_root, &target_root, &manifest)
            .expect_err("must refuse conflict");
        assert!(error.to_string().contains("Refusing to overwrite"));
        assert_eq!(
            std::fs::read(target_root.join("a.txt")).expect("read existing"),
            b"existing"
        );
        assert!(!target_root.join("empty").exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn publish_temp_bundle_moves_new_root_atomically() {
        let dir = test_dir("bundle-publish");
        let temp_root = dir.join("temp-bundle");
        let target_root = dir.join("target-bundle");
        let manifest = BundleManifest {
            version: mitsuzo_bundle::BUNDLE_FORMAT_VERSION,
            kind: BundleKind::Files,
            directories: vec!["empty".into()],
            files: vec![mitsuzo_bundle::BundleFile {
                path: "a.txt".into(),
                size: 3,
                hash: mitsuzo_core::blake3_digest(b"one").expect("hash"),
                content_type: "text/plain".into(),
                extents: Vec::new(),
            }],
            blocks: Vec::new(),
            total_uncompressed_size: 3,
            archive_size: 0,
        };
        std::fs::create_dir_all(temp_root.join("empty")).expect("temp dirs");
        std::fs::write(temp_root.join("a.txt"), b"one").expect("temp file");
        publish_temp_bundle(&temp_root, &target_root, &manifest).expect("publish");
        assert_eq!(
            std::fs::read(target_root.join("a.txt")).expect("read published"),
            b"one"
        );
        assert!(target_root.join("empty").is_dir());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn single_output_resolves_existing_directory_without_overwriting() {
        let dir = test_dir("single-dir");
        let output = dir.to_string_lossy().to_string();
        let resolved = resolve_single_output(Some(&output), BundleKind::Files, false, "one.txt")
            .expect("file target");
        assert_eq!(resolved, dir.join("one.txt"));
        assert_eq!(
            resolve_single_output(Some("-"), BundleKind::Files, false, "one.txt"),
            None
        );
        assert_eq!(
            resolve_single_output(None, BundleKind::Text, false, "paste.txt"),
            None
        );
        assert_eq!(
            resolve_single_output(None, BundleKind::Files, false, "one.txt"),
            Some(PathBuf::from("one.txt"))
        );
        let target = dir.join("one.txt");
        std::fs::write(&target, b"existing").expect("write existing");
        let error = publish_temp_file(&dir.join("missing-temp"), &target)
            .expect_err("existing target must refuse overwrite");
        assert!(error.to_string().contains("Refusing to overwrite"));
        let _ = std::fs::remove_dir_all(dir);
    }
}
