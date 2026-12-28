//! Browser-side online import/export for local capsules. Payload bytes are
//! streamed to/from local storage without re-encrypting content.

use crate::BASE_URL;
use crate::bundle_web::{fetch_stream, next_stream_chunk, read_frame_from_stream};
use crate::capsule_web::{LocalStorage, OpenedLocalCapsule};
use crate::utils::{do_xhr_get, do_xhr_post, do_xhr_post_headers, do_xhr_put_headers};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use mitsuzo_bundle::{ArchiveExtractor, decode_manifest, validate_manifest};
use mitsuzo_capsule::{
    CapsuleDescriptor, OnlineDeliveryPolicy, OnlineDeliveryProtection, ProtectionSpec,
    build_keyring, build_online_capsule_request, descriptor_hash, encode_prefix, random_content_id,
    seal_capsule_commitment_for_content, verify_online_capsule_commitment,
};
use mitsuzo_core::{
    ContentCipherKind, ContentStreamDecoder, V2CommitmentContext, blake3_digest,
    compute_burn_receipt, compute_password_hash, decrypt_metadata, derive_keys,
    get_ciphertext_size, unwrap_content_key, verify_v2_commitment,
};
use mitsuzo_types::{
    CAPSULE_COMMITMENT_RECORD_LEN, GetPasteV2Header, GetSaltResponse, InitPasteResponse,
    PasteAuthMode, UPLOAD_CHUNK_SIZE, VersionedPasteFrame, encode_capsule_create,
    split_versioned_paste_frame, v2_commitment_ciphertext_len,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::Zeroize;

fn format_size(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * KB;
    const GB: u64 = 1024 * MB;
    if bytes >= GB {
        format!("{:.1} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.1} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.1} KB", bytes as f64 / KB as f64)
    } else {
        format!("{bytes} B")
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

async fn upload_chunk_retry(
    url: &str,
    body: Vec<u8>,
    upload_token: &str,
    cancel_flag: Arc<AtomicBool>,
    mut on_progress: impl FnMut(u64, u64),
) -> Result<(), String> {
    let mut last_error = String::new();
    for attempt in 0..3u32 {
        if cancel_flag.load(Ordering::Relaxed) {
            return Err("upload cancelled".to_string());
        }
        match do_xhr_put_headers(
            url,
            body.clone(),
            vec![("X-Upload-Token".to_string(), upload_token.to_string())],
            cancel_flag.clone(),
            &mut on_progress,
        )
        .await
        {
            Ok(response) if (200..300).contains(&response.status) => return Ok(()),
            Ok(response)
                if response.status == 408
                    || response.status == 425
                    || response.status == 429
                    || (500..600).contains(&response.status) =>
            {
                last_error = format!("HTTP {}", response.status);
            }
            Ok(response) => return Err(format!("upload rejected: HTTP {}", response.status)),
            Err(error) => last_error = error,
        }
        crate::utils::sleep_ms(400 * (attempt + 1)).await;
    }
    Err(format!("upload failed: {last_error}"))
}

async fn cancel_remote(id: &str, token: &str) {
    let _ = do_xhr_post_headers(
        &format!("{BASE_URL}/api/paste/{id}/cancel"),
        Vec::new(),
        vec![("X-Upload-Token".to_string(), token.to_string())],
        |_, _| {},
    )
    .await;
}

/// Export a local capsule to an online protocol v3 paste using fresh server
/// delivery credentials while uploading the capsule payload unchanged.
pub async fn export_to_online(
    opened: &OpenedLocalCapsule,
    delivery_password: String,
    ttl_seconds: u32,
    try_count: u32,
    mut on_progress: impl FnMut(String, f32),
) -> Result<String, String> {
    on_progress("Creating online delivery request".to_string(), 2.0);
    let policy = OnlineDeliveryPolicy {
        protection: OnlineDeliveryProtection::Password {
            password: delivery_password,
        },
        try_count,
        ttl_seconds,
        allow_download: true,
        burn_after_read: false,
    };
    let request = build_online_capsule_request(
        &opened.opened.descriptor,
        &opened.opened.encrypted_metadata,
        &opened.opened.content_key,
        &policy,
    )
    .map_err(|error| error.to_string())?;
    let body = encode_capsule_create(&request);
    let init = do_xhr_post(&format!("{BASE_URL}/api/paste"), body, |_, _| {})
        .await
        .map_err(|error| format!("Failed to initialize online paste: {error}"))?;
    if !(200..300).contains(&init.status) {
        return Err(format!(
            "Failed to initialize online paste: HTTP {}",
            init.status
        ));
    }
    let init: InitPasteResponse = init
        .body
        .as_deref()
        .and_then(|body| bitcode::decode(body).ok())
        .ok_or_else(|| "Failed to decode online paste initialization response".to_string())?;
    let id = init.id;
    let token = STANDARD.encode(init.upload_token);
    let cancel = Arc::new(AtomicBool::new(false));
    let payload_len = opened.reader.size();
    let total_upload_chunks = payload_len.div_ceil(UPLOAD_CHUNK_SIZE as u64).max(1);
    let mut upload_index = 0u32;
    let mut offset = 0u64;
    while offset < payload_len {
        let take = ((payload_len - offset) as usize).min(UPLOAD_CHUNK_SIZE);
        on_progress(
            format!(
                "Reading payload chunk {}/{}",
                upload_index + 1,
                total_upload_chunks
            ),
            5.0 + 90.0 * offset as f32 / payload_len.max(1) as f32,
        );
        let chunk = match opened.reader.read_range(offset, take).await {
            Ok(chunk) => chunk,
            Err(error) => {
                cancel_remote(&id, &token).await;
                return Err(error);
            }
        };
        let chunk_len = chunk.len() as u64;
        let chunk_number = upload_index + 1;
        let base = offset;
        on_progress(
            format!(
                "Uploading chunk {}/{} · 0 B / {}",
                chunk_number,
                total_upload_chunks,
                format_size(chunk_len)
            ),
            5.0 + 90.0 * base as f32 / payload_len.max(1) as f32,
        );
        let url = format!("{BASE_URL}/api/paste/{id}/chunk/{upload_index}");
        let mut upload_progress = |loaded: u64, total: u64| {
            let fraction = if total > 0 {
                (loaded as f64 / total as f64).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let chunk_loaded = ((chunk_len as f64) * fraction) as u64;
            let completed = base.saturating_add(chunk_loaded);
            on_progress(
                format!(
                    "Uploading chunk {}/{} · {} / {} · total {} / {}",
                    chunk_number,
                    total_upload_chunks,
                    format_size(chunk_loaded.min(chunk_len)),
                    format_size(chunk_len),
                    format_size(completed.min(payload_len)),
                    format_size(payload_len)
                ),
                5.0 + 90.0 * completed as f32 / payload_len.max(1) as f32,
            );
        };
        if let Err(error) =
            upload_chunk_retry(&url, chunk, &token, cancel.clone(), &mut upload_progress).await
        {
            cancel_remote(&id, &token).await;
            return Err(error);
        }
        upload_index += 1;
        offset += take as u64;
        on_progress(
            format!(
                "Uploaded chunk {}/{} · {} / {}",
                upload_index,
                total_upload_chunks,
                format_size(offset),
                format_size(payload_len)
            ),
            5.0 + 90.0 * offset as f32 / payload_len.max(1) as f32,
        );
    }
    on_progress("Finalizing online paste".to_string(), 97.0);
    let complete = do_xhr_post_headers(
        &format!("{BASE_URL}/api/paste/{id}/complete"),
        Vec::new(),
        vec![("X-Upload-Token".to_string(), token.clone())],
        |_, _| {},
    )
    .await;
    match complete {
        Ok(response) if (200..300).contains(&response.status) => Ok(id),
        Ok(response) => {
            cancel_remote(&id, &token).await;
            Err(format!(
                "Failed to finalize online paste: HTTP {}",
                response.status
            ))
        }
        Err(error) => {
            cancel_remote(&id, &token).await;
            Err(format!("Failed to finalize online paste: {error}"))
        }
    }
}

struct OnlinePasteFrame {
    header: GetPasteV2Header,
    capsule_v3: bool,
    reader: web_sys::ReadableStreamDefaultReader,
    pending: Vec<u8>,
}

async fn fetch_online_bundle(
    id: &str,
    headers: Vec<(String, String)>,
) -> Result<OnlinePasteFrame, String> {
    let fetch = fetch_stream(&format!("{BASE_URL}/api/paste/{id}/data"), &headers).await?;
    if fetch.status == 401 {
        return Err("Wrong password or online authentication failed".to_string());
    }
    if !(200..300).contains(&fetch.status) {
        return Err(format!(
            "Failed to fetch online paste: HTTP {}",
            fetch.status
        ));
    }
    let reader = fetch.reader;
    let mut pending = Vec::new();
    let frame_bytes = read_frame_from_stream(&reader, &mut pending).await?;
    match split_versioned_paste_frame(&frame_bytes).map_err(|error| error.to_string())? {
        VersionedPasteFrame::V2 { header, .. } => {
            if header.protocol_version != 2 {
                return Err("Unsupported online paste protocol".to_string());
            }
            Ok(OnlinePasteFrame {
                header,
                capsule_v3: false,
                reader,
                pending,
            })
        }
        VersionedPasteFrame::Capsule { header, .. } => Ok(OnlinePasteFrame {
            header,
            capsule_v3: true,
            reader,
            pending,
        }),
        VersionedPasteFrame::Legacy { .. } => {
            Err("Legacy text/file pastes cannot be imported as capsules".to_string())
        }
    }
}

fn open_delivery_key(
    header: &GetPasteV2Header,
    password_kek: &[u8; 32],
) -> Result<[u8; 32], String> {
    let envelope = header
        .key
        .as_ref()
        .ok_or_else(|| "Online paste has no password key envelope".to_string())?;
    unwrap_content_key(&envelope.wrapped_key, &envelope.wrap_nonce, password_kek)
        .map_err(|error| format!("Wrong password: {error}"))
}

/// Import a password-protected online v2 or v3 paste into local storage,
/// preserving content ciphertext and (for v3) the existing capsule commitment.
pub async fn import_from_online(id: &str, password: &str) -> Result<String, String> {
    let salt_response = do_xhr_get(
        &format!("{BASE_URL}/api/paste/{id}/salt"),
        Vec::new(),
        |_, _| {},
    )
    .await
    .map_err(|error| format!("Failed to probe online paste: {error}"))?;
    if salt_response.status == 404 {
        return Err("Online paste was not found".to_string());
    }
    if !(200..300).contains(&salt_response.status) {
        return Err(format!(
            "Failed to probe online paste: HTTP {}",
            salt_response.status
        ));
    }
    let salt_info: GetSaltResponse = salt_response
        .body
        .as_deref()
        .and_then(|body| bitcode::decode(body).ok())
        .ok_or_else(|| "Invalid salt response".to_string())?;
    if salt_info.mode != PasteAuthMode::Password {
        return Err("Recipient-mode online import requires signing in; unlock the recipient account or export the capsule from the recipient client".to_string());
    }
    let salt = salt_info
        .salt
        .ok_or_else(|| "Online paste salt is missing".to_string())?;
    let (mut derived_key, mut validation_key) =
        derive_keys(password, &salt).map_err(|error| format!("Key derivation failed: {error}"))?;
    let mut password_hash = compute_password_hash(&validation_key, &salt);
    let auth = STANDARD.encode(password_hash);
    password_hash.zeroize();
    validation_key.zeroize();
    let headers = vec![("X-Password-Hash".to_string(), auth)];
    let mut frame = fetch_online_bundle(id, headers).await?;
    if frame.header.id != id {
        derived_key.zeroize();
        return Err("Online paste ID mismatch".to_string());
    }
    if frame.header.nonce.len() != frame.header.cipher.nonce_len() {
        derived_key.zeroize();
        return Err("Online paste nonce does not match cipher".to_string());
    }
    let result = import_frame_to_local(&mut frame, password, &derived_key).await;
    derived_key.zeroize();
    result
}

async fn import_frame_to_local(
    frame: &mut OnlinePasteFrame,
    password: &str,
    password_kek: &[u8; 32],
) -> Result<String, String> {
    let header = frame.header.clone();
    let content_key = open_delivery_key(&header, password_kek)?;
    let manifest_bytes = decrypt_metadata(&content_key, &header.encrypted_metadata)
        .map_err(|error| format!("Failed to decrypt online metadata: {error}"))?;
    let manifest = decode_manifest(&manifest_bytes).map_err(|error| error.to_string())?;
    validate_manifest(&manifest).map_err(|error| error.to_string())?;
    let archive_size =
        usize::try_from(manifest.archive_size).map_err(|_| "Archive is too large".to_string())?;
    let content_len = get_ciphertext_size(archive_size);
    let commitment_len = if frame.capsule_v3 {
        CAPSULE_COMMITMENT_RECORD_LEN
    } else {
        v2_commitment_ciphertext_len(header.id.len())
    };
    let expected_payload = content_len
        .checked_add(commitment_len)
        .ok_or_else(|| "Payload length overflow".to_string())?;
    if header.ciphertext_size != expected_payload as u64 {
        return Err("Online paste ciphertext size does not match bundle manifest".to_string());
    }
    if header.total_chunks as usize
        != if manifest.archive_size == 0 {
            1
        } else {
            manifest.archive_size.div_ceil(65536) as usize
        }
    {
        return Err("Online paste chunk count does not match bundle manifest".to_string());
    }
    let storage = LocalStorage::open().await?;
    let legacy_manifest_hash = blake3_digest(&manifest_bytes).map_err(|error| error.to_string())?;

    // v3 reuses the existing payload + commitment; write to a temporary id
    // until the commitment reveals the immutable content ID. v2 gets a fresh
    // random capsule content ID and a fresh capsule commitment.
    let v2_content_id = if frame.capsule_v3 {
        None
    } else {
        Some(random_content_id().map_err(|error| error.to_string())?)
    };
    let working_id = if frame.capsule_v3 {
        format!(
            "temp{}",
            hex(&random_content_id().map_err(|error| error.to_string())?)
        )
    } else {
        hex(&v2_content_id.expect("v2 content ID"))
    };
    let mut writer = storage.open_payload_writer(&working_id).await?;
    let cipher = ContentCipherKind::from(header.cipher);
    let mut decoder = ContentStreamDecoder::new(
        cipher,
        &content_key,
        &header.nonce,
        header.total_chunks,
        manifest.archive_size,
    )
    .map_err(|error| error.to_string())?;
    let mut extractor =
        ArchiveExtractor::new(&manifest, None).map_err(|error| error.to_string())?;
    let mut plaintext = Vec::new();
    let mut commitment = Vec::with_capacity(commitment_len);
    let mut content_remaining = content_len;
    let mut commit_remaining = commitment_len;
    let mut received = 0usize;
    let capsule_v3 = frame.capsule_v3;
    let mut handle_chunk = |bytes: &[u8]| -> Result<Vec<u8>, String> {
        if received + bytes.len() > expected_payload {
            return Err("Online paste contained trailing ciphertext".to_string());
        }
        received += bytes.len();
        let mut rest = bytes;
        let mut to_write = Vec::new();
        while !rest.is_empty() && content_remaining > 0 {
            let take = content_remaining.min(rest.len());
            let piece = &rest[..take];
            decoder
                .push(piece, &mut plaintext)
                .map_err(|error| error.to_string())?;
            if !plaintext.is_empty() {
                extractor
                    .feed(&plaintext, &mut |_chunk| Ok(()))
                    .map_err(|error| error.to_string())?;
                plaintext.clear();
            }
            to_write.extend_from_slice(piece);
            content_remaining -= take;
            rest = &rest[take..];
        }
        if !rest.is_empty() {
            if commit_remaining == 0 {
                return Err("Online paste contained trailing ciphertext".to_string());
            }
            let take = commit_remaining.min(rest.len());
            commitment.extend_from_slice(&rest[..take]);
            if capsule_v3 {
                to_write.extend_from_slice(&rest[..take]);
            }
            commit_remaining -= take;
            rest = &rest[take..];
            if !rest.is_empty() {
                return Err("Online paste contained trailing ciphertext".to_string());
            }
        }
        Ok(to_write)
    };
    let pending = std::mem::take(&mut frame.pending);
    let out = handle_chunk(&pending)?;
    if !out.is_empty() {
        writer.write(&out).await?;
    }
    while let Some(bytes) = next_stream_chunk(&frame.reader).await? {
        let out = handle_chunk(&bytes)?;
        if !out.is_empty() {
            writer.write(&out).await?;
        }
    }
    if received != expected_payload || content_remaining != 0 || commit_remaining != 0 {
        writer.abort().await;
        let _ = storage.remove_meta(&working_id).await;
        return Err("Online paste ciphertext was truncated".to_string());
    }
    decoder.finish().map_err(|error| error.to_string())?;
    let summary = extractor.finish().map_err(|error| error.to_string())?;
    if !frame.capsule_v3 {
        let committed = verify_v2_commitment(
            cipher,
            &content_key,
            &header.nonce,
            &commitment,
            V2CommitmentContext {
                paste_id: &header.id,
                total_chunks: header.total_chunks,
                archive_len: manifest.archive_size,
                manifest_hash: &legacy_manifest_hash,
            },
        )
        .map_err(|error| error.to_string())?;
        if summary.archive_hash != committed {
            writer.abort().await;
            let _ = storage.remove_meta(&working_id).await;
            return Err("Online archive hash does not match commitment".to_string());
        }
        let content_id = v2_content_id.expect("v2 content ID");
        let descriptor = CapsuleDescriptor::for_bundle(
            content_id,
            header.cipher,
            header.nonce.clone(),
            &manifest,
        )
        .map_err(|error| error.to_string())?;
        let descriptor_bytes = descriptor.encode().map_err(|error| error.to_string())?;
        let descriptor_hash_value = descriptor_hash(&descriptor_bytes);
        let keyring = build_keyring(
            &descriptor,
            &descriptor_hash_value,
            &content_key,
            vec![ProtectionSpec::Password {
                password: password.to_string(),
                public_hint: None,
            }],
        )
        .map_err(|error| error.to_string())?;
        let capsule_commitment = seal_capsule_commitment_for_content(
            &content_key,
            &descriptor,
            &descriptor_bytes,
            &header.encrypted_metadata,
            &manifest_bytes,
            &summary.archive_hash,
        )
        .map_err(|error| error.to_string())?;
        writer.write(&capsule_commitment).await?;
        writer.finish().await?;
        let prefix = encode_prefix(
            &descriptor,
            &keyring,
            &header.encrypted_metadata,
            descriptor.ciphertext_length,
        )
        .map_err(|error| error.to_string())?;
        if let Err(error) = storage.write_meta(&working_id, &prefix).await {
            let _ = storage.delete(&working_id).await;
            return Err(error);
        }
        return Ok(working_id);
    }
    // v3: verify the existing capsule commitment and reuse the payload.
    let verified = verify_online_capsule_commitment(&header, &commitment, &content_key)
        .map_err(|error| error.to_string())?;
    if verified.archive_hash != summary.archive_hash {
        writer.abort().await;
        let _ = storage.remove_meta(&working_id).await;
        return Err("Capsule archive hash does not match commitment".to_string());
    }
    let final_id = hex(&verified.descriptor.content_id);
    if storage.read_meta(&final_id).await.is_ok() {
        writer.abort().await;
        let _ = storage.remove_meta(&working_id).await;
        return Err("A capsule with this content ID is already stored".to_string());
    }
    let keyring = build_keyring(
        &verified.descriptor,
        &verified.descriptor_hash,
        &content_key,
        vec![ProtectionSpec::Password {
            password: password.to_string(),
            public_hint: None,
        }],
    )
    .map_err(|error| error.to_string())?;
    let prefix = encode_prefix(
        &verified.descriptor,
        &keyring,
        &verified.encrypted_metadata,
        verified.descriptor.ciphertext_length,
    )
    .map_err(|error| error.to_string())?;
    writer.finish().await?;
    if let Err(error) = storage.write_meta(&final_id, &prefix).await {
        let _ = storage.delete(&working_id).await;
        let _ = storage.delete(&final_id).await;
        return Err(error);
    }
    // Copy the verified temp payload to the final content-ID payload file.
    let temp_reader = storage.open_payload_reader(&working_id).await?;
    let mut final_writer = match storage.open_payload_writer(&final_id).await {
        Ok(writer) => writer,
        Err(error) => {
            let _ = storage.delete(&final_id).await;
            let _ = storage.delete(&working_id).await;
            return Err(error);
        }
    };
    let mut offset = 0u64;
    while offset < temp_reader.size() {
        let take = ((temp_reader.size() - offset) as usize).min(UPLOAD_CHUNK_SIZE);
        match temp_reader.read_range(offset, take).await {
            Ok(bytes) => {
                if let Err(error) = final_writer.write(&bytes).await {
                    final_writer.abort().await;
                    let _ = storage.delete(&final_id).await;
                    let _ = storage.delete(&working_id).await;
                    return Err(error);
                }
                offset += take as u64;
            }
            Err(error) => {
                final_writer.abort().await;
                let _ = storage.delete(&final_id).await;
                let _ = storage.delete(&working_id).await;
                return Err(error);
            }
        }
    }
    if let Err(error) = final_writer.finish().await {
        let _ = storage.delete(&final_id).await;
        let _ = storage.delete(&working_id).await;
        return Err(error);
    }
    let _ = storage.delete(&working_id).await;
    if header.burn_after_read {
        let receipt = compute_burn_receipt(&content_key);
        let _ = do_xhr_post(
            &format!("{BASE_URL}/api/paste/{}/burn", header.id),
            receipt.to_vec(),
            |_, _| {},
        )
        .await;
    }
    Ok(final_id)
}
