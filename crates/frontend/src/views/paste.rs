use crate::BASE_URL;
use crate::account::{
    AccountSession, RecipientEphemeral, solve_account_challenge, unlock_local_account, use_account,
    use_recipient_ephemerals,
};
use crate::bundle_web::{
    ExtractCallbacks, TarStream, extract_v2_stream, fetch_stream, read_all_remaining,
    read_frame_from_stream,
};
use crate::capsule_web::LocalStorage;
use crate::components::PopupContext;
use crate::sanitize_id;
use crate::utils::{
    XhrResponse, copy_to_clipboard, do_xhr_get, do_xhr_post, do_xhr_post_headers, sleep_ms,
};
use base64::{Engine as _, engine::general_purpose};
use dioxus::prelude::*;
use dioxus_i18n::t;
use mitsuzo_bundle::{
    ArchiveExtractor, BundleKind, BundleManifest, decode_manifest, encode_manifest,
};
use mitsuzo_capsule::{
    CapsuleDescriptor, ProtectionSpec, build_keyring, descriptor_hash, encode_prefix,
    random_content_id, seal_capsule_commitment_for_content, verify_online_capsule_commitment,
};
use mitsuzo_core::{
    Blake3CommitmentContext, Blake3Hasher, ContentCipherKind, ContentStreamDecoder,
    V2CommitmentContext, compute_burn_receipt, compute_password_hash, derive_keys, encrypt_setup,
    get_chunk_bounds, get_ciphertext_size, get_plaintext_size, kid_from_pubkey,
    open_content_key_for_legacy_xwing, open_content_key_for_recipient,
    open_content_key_for_xwing_account, open_content_key_for_xwing_shared, unwrap_content_key,
    verify_blake3_commitment, verify_v2_commitment,
};
use mitsuzo_types::{
    BLAKE3_COMMITMENT_CIPHERTEXT_LEN, CAPSULE_COMMITMENT_RECORD_LEN, ChangePasswordRequest,
    DataType, FailedAttempt, GetPasteHeader, GetPasteV2Header, GetSaltResponse, KeyEnvelope,
    PROTOCOL_VERSION_CAPSULE, PasteAuthMode, RecipientAuthChallenge, VersionedPasteFrame,
    blake3_metadata_binding, split_paste_frame_with_nonce, split_versioned_paste_frame,
    v2_commitment_ciphertext_len,
};
use wasm_bindgen::JsCast;
use web_sys::{Blob, BlobPropertyBag, HtmlAnchorElement, Url, js_sys};
use zeroize::Zeroize;

const PROGRESS_DEBOUNCE_MS: f64 = 100.0;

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

fn now_ms() -> f64 {
    web_sys::window()
        .and_then(|window| window.performance())
        .map(|performance| performance.now())
        .unwrap_or(0.0)
}

fn validate_integrity_frame<'a>(
    header: &GetPasteHeader,
    expected_paste_id: &str,
    blake3_format: bool,
    xchacha_nonce: Option<[u8; 24]>,
    encryption_key: &[u8; 32],
    ciphertext: &'a [u8],
) -> Result<(&'a [u8], Option<[u8; 32]>), String> {
    if !blake3_format {
        return Ok((ciphertext, None));
    }
    if header.id != expected_paste_id {
        return Err("Paste ID does not match the requested paste".to_string());
    }
    let data_len = ciphertext
        .len()
        .checked_sub(BLAKE3_COMMITMENT_CIPHERTEXT_LEN)
        .ok_or_else(|| "Missing authenticated file commitment".to_string())?;
    let metadata = blake3_metadata_binding(
        &header.id,
        &header.data_type,
        &header.filename,
        &header.content_type,
        header.total_chunks,
        header.total_size,
        header.allow_download,
        header.burn_after_read,
    );
    let expected_hash = match xchacha_nonce {
        Some(nonce) => verify_blake3_commitment(
            ContentCipherKind::XChaCha20Poly1305,
            encryption_key,
            &nonce,
            &ciphertext[data_len..],
            Blake3CommitmentContext {
                paste_id: &header.id,
                total_chunks: header.total_chunks,
                plaintext_len: header.total_size,
                metadata: &metadata,
            },
        )?,
        None => verify_blake3_commitment(
            ContentCipherKind::ChaCha20Poly1305,
            encryption_key,
            &header.nonce,
            &ciphertext[data_len..],
            Blake3CommitmentContext {
                paste_id: &header.id,
                total_chunks: header.total_chunks,
                plaintext_len: header.total_size,
                metadata: &metadata,
            },
        )?,
    };
    Ok((&ciphertext[..data_len], Some(expected_hash)))
}

pub struct PasteContent {
    pub bytes: Vec<u8>,
    pub data_type: DataType,
    pub filename: Option<String>,
    pub content_type: Option<String>,
    pub allow_download: bool,
    pub bundle: Option<BundleViewState>,
    pub capsule: Option<BundleViewState>,
}

#[derive(Clone, PartialEq)]
pub enum BundleAuthState {
    Password { password_hash: [u8; 32] },
    Recipient(RecipientKey),
}

#[derive(Clone, PartialEq)]
pub struct BundleViewState {
    pub manifest: BundleManifest,
    pub header: GetPasteV2Header,
    pub manifest_hash: [u8; 32],
    pub content_key: [u8; 32],
    pub auth: BundleAuthState,
}

#[derive(Clone, Debug)]
pub struct ProgressState {
    pub status: String,
    pub progress: f32,
}

/// Key material for recipient-mode decryption: either a logged-in account
/// scalar or the sender's ephemeral key for this paste.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct RecipientKey {
    kid: [u8; 32],
    legacy_kid: [u8; 32],
    scalar: [u8; 32],
    uses_xwing_account_key: bool,
    /// Public key paired with a sender-held ephemeral scalar. Ignored for a
    /// recipient account scalar, which uses the envelope ephemeral public key.
    sender_recipient_pub: Option<[u8; 32]>,
    xwing_shared_secret: Option<[u8; 32]>,
}

impl RecipientKey {
    fn for_paste(&self, paste_kid: [u8; 32]) -> Option<Self> {
        if self.kid == paste_kid || self.legacy_kid == paste_kid {
            Some(Self {
                kid: paste_kid,
                uses_xwing_account_key: paste_kid != self.legacy_kid,
                ..*self
            })
        } else {
            None
        }
    }
}

fn open_v2_bundle(
    header: &GetPasteV2Header,
    password_kek: Option<&[u8; 32]>,
    recipient: Option<&RecipientKey>,
) -> Result<([u8; 32], BundleManifest, [u8; 32]), String> {
    let cek = if let Some(kek) = password_kek {
        let envelope = header
            .key
            .as_ref()
            .ok_or_else(|| "Missing wrapped content key".to_string())?;
        unwrap_content_key(&envelope.wrapped_key, &envelope.wrap_nonce, kek)?
    } else if let Some(key) = recipient {
        let envelope = header
            .recipient
            .as_ref()
            .ok_or_else(|| "Missing recipient envelope".to_string())?;
        if let Some(kem_ciphertext) = header.xwing_ciphertext.as_ref() {
            match key.xwing_shared_secret {
                Some(shared_secret) => open_content_key_for_xwing_shared(
                    &shared_secret,
                    &envelope.nonce,
                    &envelope.sealed_cek,
                )?,
                None if key.uses_xwing_account_key => open_content_key_for_xwing_account(
                    &key.scalar,
                    kem_ciphertext,
                    &envelope.nonce,
                    &envelope.sealed_cek,
                )?,
                None => open_content_key_for_legacy_xwing(
                    &key.scalar,
                    kem_ciphertext,
                    &envelope.nonce,
                    &envelope.sealed_cek,
                )?,
            }
        } else {
            let peer = key
                .sender_recipient_pub
                .as_ref()
                .unwrap_or(&envelope.ephemeral_pub);
            open_content_key_for_recipient(
                &key.scalar,
                peer,
                &envelope.nonce,
                &envelope.sealed_cek,
            )?
        }
    } else {
        return Err("Missing key material".to_string());
    };
    let metadata = mitsuzo_core::decrypt_metadata(&cek, &header.encrypted_metadata)?;
    let manifest = decode_manifest(&metadata).map_err(|error| error.to_string())?;
    let encoded = encode_manifest(&manifest).map_err(|error| error.to_string())?;
    let manifest_hash =
        mitsuzo_core::blake3_digest(&encoded).map_err(|error| format!("BLAKE3 failed: {error}"))?;
    Ok((cek, manifest, manifest_hash))
}

async fn bundle_auth_headers(
    id: &str,
    auth: &BundleAuthState,
) -> Result<Vec<(String, String)>, String> {
    match auth {
        BundleAuthState::Password { password_hash } => Ok(vec![(
            "X-Password-Hash".to_string(),
            general_purpose::STANDARD.encode(password_hash),
        )]),
        BundleAuthState::Recipient(key) => {
            let challenge_resp = do_xhr_get(
                &format!("{}/api/paste/{}/challenge", BASE_URL, id),
                vec![("X-Account-Kid".to_string(), to_hex(&key.kid))],
                |_, _| {},
            )
            .await?;
            if !(200..300).contains(&challenge_resp.status) {
                return Err(format!(
                    "Failed to fetch challenge: {}",
                    challenge_resp.status
                ));
            }
            let challenge: RecipientAuthChallenge = challenge_resp
                .body
                .as_ref()
                .and_then(|body| bitcode::decode(body).ok())
                .ok_or_else(|| "Invalid challenge response".to_string())?;
            let response = solve_account_challenge(&key.scalar, &challenge.challenge)?;
            let proof = format!(
                "{}:{}",
                to_hex(&key.kid[..20]),
                general_purpose::STANDARD.encode(response)
            );
            Ok(vec![("X-Account-Proof".to_string(), proof)])
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_v2_bundle(
    current_id: &str,
    header: GetPasteV2Header,
    reader: web_sys::ReadableStreamDefaultReader,
    mut pending: Vec<u8>,
    cek: [u8; 32],
    manifest: BundleManifest,
    manifest_hash: [u8; 32],
    auth: BundleAuthState,
    password_hash: Option<[u8; 32]>,
    mut popup_ctx: Signal<PopupContext>,
    mut try_count: Signal<Option<u32>>,
    mut ttl: Signal<Option<u64>>,
    mut progress: Signal<Option<ProgressState>>,
    mut paste_content: Signal<Option<PasteContent>>,
    mut burn_after_read: Signal<bool>,
    mut content_key: Signal<Option<[u8; 32]>>,
    mut old_password_hash: Option<Signal<Option<[u8; 32]>>>,
    mut can_change_password: Signal<bool>,
    mut recipient_session: Signal<Option<RecipientKey>>,
) {
    if header.id != current_id {
        popup_ctx.write().show_error(t!(
            "error-decryption-failed",
            error: "Paste ID does not match the requested paste"
        ));
        progress.set(None);
        return;
    }
    content_key.set(Some(cek));
    try_count.set(Some(header.try_count));
    ttl.set(Some(header.ttl));
    burn_after_read.set(header.burn_after_read);
    if let Some(hash) = password_hash
        && let Some(signal) = old_password_hash.as_mut()
    {
        signal.set(Some(hash));
    }
    can_change_password.set(password_hash.is_some() && !header.burn_after_read);
    if let BundleAuthState::Recipient(key) = auth.clone() {
        recipient_session.set(Some(key));
    }
    let view_state = BundleViewState {
        manifest: manifest.clone(),
        header: header.clone(),
        manifest_hash,
        content_key: cek,
        auth: auth.clone(),
    };
    let single = manifest.kind == BundleKind::Text || manifest.files.len() == 1;
    if !single {
        paste_content.set(Some(PasteContent {
            bytes: Vec::new(),
            data_type: DataType::Bundle,
            filename: None,
            content_type: None,
            allow_download: header.allow_download,
            bundle: Some(view_state.clone()),
            capsule: Some(view_state),
        }));
        progress.set(None);
        return;
    }
    let file = manifest.files.first().cloned();
    let Some(file) = file else {
        popup_ctx.write().show_error(t!(
            "error-decryption-failed",
            error: "Bundle manifest has no files"
        ));
        progress.set(None);
        return;
    };
    let mut bytes = Vec::new();
    let mut last_progress_ms = now_ms();
    let mut progress_signal = progress;
    let mut callbacks = ExtractCallbacks {
        on_chunk: &mut |_index, _offset, data| {
            bytes.extend_from_slice(data);
            Ok(())
        },
        on_progress: &mut |loaded, total| {
            let current_ms = now_ms();
            if current_ms - last_progress_ms >= PROGRESS_DEBOUNCE_MS || loaded == total {
                last_progress_ms = current_ms;
                let percent = if total == 0 {
                    100.0
                } else {
                    loaded as f32 / total as f32 * 100.0
                };
                progress_signal.set(Some(ProgressState {
                    status: format!(
                        "{} · {:.1} / {:.1} MiB",
                        t!("progress-decrypting-percent", percent: format!("{percent:.0}")),
                        loaded as f32 / 1_048_576.0,
                        total as f32 / 1_048_576.0
                    ),
                    progress: percent,
                }));
            }
        },
    };
    progress.set(Some(ProgressState {
        status: t!("progress-downloading-content"),
        progress: 0.0,
    }));
    let result = extract_v2_stream(
        &reader,
        &mut pending,
        &header,
        &manifest,
        &manifest_hash,
        &cek,
        Some(&file.path),
        &mut callbacks,
    )
    .await;
    if let Err(error) = result {
        popup_ctx
            .write()
            .show_error(t!("error-decryption-failed", error: error));
        progress.set(None);
        return;
    }
    if header.burn_after_read {
        let receipt = compute_burn_receipt(&cek);
        let burn_result = do_xhr_post(
            &format!("{}/api/paste/{}/burn", BASE_URL, current_id),
            receipt.to_vec(),
            |_, _| {},
        )
        .await;
        match burn_result {
            Ok(response) if (200..300).contains(&response.status) => {
                popup_ctx.write().show_error(t!("burn-complete"));
            }
            Ok(response) if response.status == 410 => {}
            _ => {}
        }
        can_change_password.set(false);
    }
    let data_type = if manifest.kind == BundleKind::Text {
        DataType::Text
    } else {
        DataType::File
    };
    let filename = if data_type == DataType::Text {
        None
    } else {
        Some(
            file.path
                .rsplit('/')
                .next()
                .unwrap_or(&file.path)
                .to_string(),
        )
    };
    paste_content.set(Some(PasteContent {
        bytes,
        data_type,
        filename,
        content_type: Some(file.content_type),
        allow_download: header.allow_download,
        bundle: None,
        capsule: Some(view_state),
    }));
    progress.set(None);
}

fn download_blob_parts(
    parts: Vec<Vec<u8>>,
    default_name: &str,
    content_type: &str,
) -> Result<(), String> {
    let array = js_sys::Array::new();
    for part in parts {
        let uint8_array = js_sys::Uint8Array::from(part.as_slice());
        array.push(&uint8_array.into());
    }
    let props = BlobPropertyBag::new();
    props.set_type(content_type);
    let blob = Blob::new_with_u8_array_sequence_and_options(&array, &props)
        .map_err(|e| format!("Failed to create blob: {:?}", e))?;
    let url = Url::create_object_url_with_blob(&blob)
        .map_err(|e| format!("Failed to create object URL: {:?}", e))?;
    let window = web_sys::window().ok_or("Failed to get browser window")?;
    let document = window.document().ok_or("Failed to get document")?;
    let anchor = document
        .create_element("a")
        .map_err(|e| format!("Failed to create anchor element: {:?}", e))?
        .dyn_into::<HtmlAnchorElement>()
        .map_err(|_| "Failed to convert to anchor element")?;
    anchor.set_href(&url);
    anchor.set_download(default_name);
    anchor.click();
    Url::revoke_object_url(&url).map_err(|e| format!("Failed to revoke object URL: {:?}", e))?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn download_bundle_payload(
    current_id: String,
    state: BundleViewState,
    only_file: Option<String>,
    mut popup_ctx: Signal<PopupContext>,
    mut progress: Signal<Option<ProgressState>>,
    mut burn_after_read: Signal<bool>,
) {
    progress.set(Some(ProgressState {
        status: t!("progress-downloading-content"),
        progress: 0.0,
    }));
    let result: Result<(), String> = async {
        let headers = bundle_auth_headers(&current_id, &state.auth).await?;
        let fetch = fetch_stream(
            &format!("{}/api/paste/{}/data", BASE_URL, current_id),
            &headers,
        )
        .await?;
        if !(200..300).contains(&fetch.status) {
            return Err(format!("HTTP {}", fetch.status));
        }
        let mut pending = Vec::new();
        let frame_bytes = read_frame_from_stream(&fetch.reader, &mut pending).await?;
        let header =
            match split_versioned_paste_frame(&frame_bytes).map_err(|error| error.to_string())? {
                VersionedPasteFrame::V2 { header, .. }
                | VersionedPasteFrame::Capsule { header, .. } => header,
                VersionedPasteFrame::Legacy { .. } => {
                    return Err("Paste format changed".to_string());
                }
            };
        if header.id != current_id
            || header.encrypted_metadata != state.header.encrypted_metadata
            || header.nonce != state.header.nonce
            || header.cipher != state.header.cipher
        {
            return Err("Paste metadata changed".to_string());
        }
        let mut last_progress_ms = now_ms();
        let mut progress_signal = progress;
        let mut on_progress = |loaded: u64, total: u64| {
            let current_ms = now_ms();
            if current_ms - last_progress_ms >= PROGRESS_DEBOUNCE_MS || loaded == total {
                last_progress_ms = current_ms;
                let percent = if total == 0 {
                    100.0
                } else {
                    loaded as f32 / total as f32 * 100.0
                };
                progress_signal.set(Some(ProgressState {
                    status: format!(
                        "{} · {:.1} / {:.1} MiB",
                        t!("progress-decrypting-percent", percent: format!("{percent:.0}")),
                        loaded as f32 / 1_048_576.0,
                        total as f32 / 1_048_576.0
                    ),
                    progress: percent,
                }));
            }
        };
        if let Some(path) = only_file.as_deref() {
            let file = state
                .manifest
                .files
                .iter()
                .find(|file| file.path == path)
                .ok_or_else(|| "File not found in bundle".to_string())?;
            let mut bytes = Vec::new();
            let mut on_chunk = |_index: usize, _offset: u64, data: &[u8]| -> Result<(), String> {
                bytes.extend_from_slice(data);
                Ok(())
            };
            let mut callbacks = ExtractCallbacks {
                on_chunk: &mut on_chunk,
                on_progress: &mut on_progress,
            };
            extract_v2_stream(
                &fetch.reader,
                &mut pending,
                &header,
                &state.manifest,
                &state.manifest_hash,
                &state.content_key,
                Some(path),
                &mut callbacks,
            )
            .await?;
            let filename = file
                .path
                .rsplit('/')
                .next()
                .unwrap_or(&file.path)
                .to_string();
            download_file(bytes, filename, Some(file.content_type.clone()))?;
        } else {
            let mut tar = TarStream::new(&state.manifest);
            let mut parts: Vec<Vec<u8>> = Vec::new();
            let mut on_chunk = |index: usize, _offset: u64, data: &[u8]| -> Result<(), String> {
                tar.on_chunk(index, data, &mut |piece| {
                    parts.push(piece);
                    Ok(())
                })
            };
            let mut callbacks = ExtractCallbacks {
                on_chunk: &mut on_chunk,
                on_progress: &mut on_progress,
            };
            extract_v2_stream(
                &fetch.reader,
                &mut pending,
                &header,
                &state.manifest,
                &state.manifest_hash,
                &state.content_key,
                None,
                &mut callbacks,
            )
            .await?;
            tar.finish(&mut |piece| {
                parts.push(piece);
                Ok(())
            })?;
            download_blob_parts(
                parts,
                &format!("paste_{current_id}.tar"),
                "application/x-tar",
            )?;
        }
        if header.burn_after_read {
            let receipt = compute_burn_receipt(&state.content_key);
            let response = do_xhr_post(
                &format!("{}/api/paste/{}/burn", BASE_URL, current_id),
                receipt.to_vec(),
                |_, _| {},
            )
            .await?;
            if (200..300).contains(&response.status) {
                burn_after_read.set(true);
            }
        }
        Ok(())
    }
    .await;
    match result {
        Ok(()) => progress.set(None),
        Err(error) => {
            popup_ctx
                .write()
                .show_error(t!("error-decryption-failed", error: error.to_string()));
            progress.set(None);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn download_paste_capsule(
    current_id: String,
    state: BundleViewState,
    password: String,
    save_local: bool,
    mut popup_ctx: Signal<PopupContext>,
    mut progress: Signal<Option<ProgressState>>,
    mut burn_after_read: Signal<bool>,
) {
    let result: Result<(), String> = async {
        if password.is_empty() {
            return Err(t!("error-password-empty").to_string());
        }
        progress.set(Some(ProgressState {
            status: t!("progress-downloading-metadata"),
            progress: 0.0,
        }));
        let headers = bundle_auth_headers(&current_id, &state.auth).await?;
        let fetch = fetch_stream(
            &format!("{}/api/paste/{}/data", BASE_URL, current_id),
            &headers,
        )
        .await?;
        if !(200..300).contains(&fetch.status) {
            return Err(format!("HTTP {}", fetch.status));
        }
        let mut pending = Vec::new();
        let frame_bytes = read_frame_from_stream(&fetch.reader, &mut pending).await?;
        let header =
            match split_versioned_paste_frame(&frame_bytes).map_err(|error| error.to_string())? {
                VersionedPasteFrame::V2 { header, .. }
                | VersionedPasteFrame::Capsule { header, .. } => header,
                VersionedPasteFrame::Legacy { .. } => {
                    return Err("Paste format changed".to_string());
                }
            };
        if header.id != current_id
            || header.encrypted_metadata != state.header.encrypted_metadata
            || header.nonce != state.header.nonce
            || header.cipher != state.header.cipher
        {
            return Err("Paste metadata changed".to_string());
        }
        let cipher = ContentCipherKind::from(header.cipher);
        let archive_size = usize::try_from(state.manifest.archive_size)
            .map_err(|_| "Archive is too large".to_string())?;
        let content_len = get_ciphertext_size(archive_size);
        let capsule_payload = header.protocol_version == PROTOCOL_VERSION_CAPSULE;
        let commitment_len = if capsule_payload {
            CAPSULE_COMMITMENT_RECORD_LEN
        } else {
            v2_commitment_ciphertext_len(header.id.len())
        };
        let expected_total = content_len
            .checked_add(commitment_len)
            .ok_or_else(|| "Ciphertext size overflow".to_string())?;
        if header.ciphertext_size != expected_total as u64 {
            return Err("Paste ciphertext size does not match its manifest".to_string());
        }
        let mut decoder = ContentStreamDecoder::new(
            cipher,
            &state.content_key,
            &header.nonce,
            header.total_chunks,
            state.manifest.archive_size,
        )
        .map_err(|error| error.to_string())?;
        let mut extractor =
            ArchiveExtractor::new(&state.manifest, None).map_err(|error| error.to_string())?;
        let mut content_parts: Vec<Vec<u8>> = Vec::new();
        let mut plaintext = Vec::new();
        let mut commitment = Vec::with_capacity(commitment_len);
        let mut content_remaining = content_len;
        let mut received = 0u64;
        let mut last_progress = now_ms();
        let expected_total_u64 = expected_total as u64;
        let mut consume = |bytes: &[u8]| -> Result<(), String> {
            received = received
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| "Response size overflow".to_string())?;
            if received > expected_total_u64 {
                return Err("Paste ciphertext contained trailing bytes".to_string());
            }
            let mut rest = bytes;
            if content_remaining > 0 {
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
                content_parts.push(piece.to_vec());
                content_remaining -= take;
                rest = &rest[take..];
            }
            if !rest.is_empty() {
                if commitment.len() + rest.len() > commitment_len {
                    return Err("Paste ciphertext contained trailing bytes".to_string());
                }
                commitment.extend_from_slice(rest);
            }
            let current = now_ms();
            if current - last_progress >= PROGRESS_DEBOUNCE_MS || received >= expected_total_u64 {
                last_progress = current;
                let percent = received as f32 / expected_total_u64.max(1) as f32 * 100.0;
                progress.set(Some(ProgressState {
                    status: format!(
                        "Verifying capsule payload · {:.1} / {:.1} MiB",
                        received as f32 / 1_048_576.0,
                        expected_total_u64 as f32 / 1_048_576.0
                    ),
                    progress: percent,
                }));
            }
            Ok(())
        };
        if !pending.is_empty() {
            let leftover = std::mem::take(&mut pending);
            consume(&leftover)?;
        }
        while let Some(chunk) = crate::bundle_web::next_stream_chunk(&fetch.reader).await? {
            consume(&chunk)?;
        }
        if received != expected_total_u64
            || content_remaining != 0
            || commitment.len() != commitment_len
        {
            return Err("Paste ciphertext was truncated".to_string());
        }
        decoder.finish().map_err(|error| error.to_string())?;
        let summary = extractor.finish().map_err(|error| error.to_string())?;

        let (descriptor, prefix, final_commitment) = if capsule_payload {
            let verified =
                verify_online_capsule_commitment(&header, &commitment, &state.content_key)
                    .map_err(|error| error.to_string())?;
            if verified.archive_hash != summary.archive_hash {
                return Err("Archive hash does not match authenticated commitment".to_string());
            }
            let keyring = build_keyring(
                &verified.descriptor,
                &verified.descriptor_hash,
                &state.content_key,
                vec![ProtectionSpec::Password {
                    password,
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
            (verified.descriptor, prefix, commitment)
        } else {
            let committed = verify_v2_commitment(
                cipher,
                &state.content_key,
                &header.nonce,
                &commitment,
                V2CommitmentContext {
                    paste_id: &header.id,
                    total_chunks: header.total_chunks,
                    archive_len: state.manifest.archive_size,
                    manifest_hash: &state.manifest_hash,
                },
            )
            .map_err(|error| error.to_string())?;
            if committed != summary.archive_hash {
                return Err("Archive hash does not match authenticated commitment".to_string());
            }
            let content_id = random_content_id().map_err(|error| error.to_string())?;
            let descriptor = CapsuleDescriptor::for_bundle(
                content_id,
                header.cipher,
                header.nonce.clone(),
                &state.manifest,
            )
            .map_err(|error| error.to_string())?;
            let descriptor_bytes = descriptor.encode().map_err(|error| error.to_string())?;
            let descriptor_hash = descriptor_hash(&descriptor_bytes);
            let keyring = build_keyring(
                &descriptor,
                &descriptor_hash,
                &state.content_key,
                vec![ProtectionSpec::Password {
                    password,
                    public_hint: None,
                }],
            )
            .map_err(|error| error.to_string())?;
            let manifest_bytes =
                encode_manifest(&state.manifest).map_err(|error| error.to_string())?;
            let fresh_commitment = seal_capsule_commitment_for_content(
                &state.content_key,
                &descriptor,
                &descriptor_bytes,
                &header.encrypted_metadata,
                &manifest_bytes,
                &summary.archive_hash,
            )
            .map_err(|error| error.to_string())?;
            let prefix = encode_prefix(
                &descriptor,
                &keyring,
                &header.encrypted_metadata,
                descriptor.ciphertext_length,
            )
            .map_err(|error| error.to_string())?;
            (descriptor, prefix, fresh_commitment)
        };
        let id_hex = to_hex(&descriptor.content_id);
        if save_local {
            let storage = LocalStorage::open().await?;
            if storage.read_meta(&id_hex).await.is_ok() {
                return Err("A capsule with this content ID is already stored locally".to_string());
            }
            storage.write_meta(&id_hex, &prefix).await?;
            let mut writer = match storage.open_payload_writer(&id_hex).await {
                Ok(writer) => writer,
                Err(error) => {
                    let _ = storage.remove_meta(&id_hex).await;
                    return Err(error);
                }
            };
            for part in &content_parts {
                if let Err(error) = writer.write(part).await {
                    writer.abort().await;
                    let _ = storage.remove_meta(&id_hex).await;
                    return Err(error);
                }
            }
            if let Err(error) = writer.write(&final_commitment).await {
                writer.abort().await;
                let _ = storage.remove_meta(&id_hex).await;
                return Err(error);
            }
            if let Err(error) = writer.finish().await {
                let _ = storage.remove_meta(&id_hex).await;
                return Err(error);
            }
            popup_ctx
                .write()
                .show_success(t!("paste-capsule-saved-local"));
        } else {
            let mut parts = vec![prefix];
            parts.extend(content_parts);
            parts.push(final_commitment);
            download_blob_parts(
                parts,
                &format!("capsule_{id_hex}.mitsu"),
                mitsuzo_capsule::CAPSULE_MIME_TYPE,
            )?;
            popup_ctx
                .write()
                .show_success(t!("paste-capsule-downloaded"));
        }
        if header.burn_after_read {
            let receipt = compute_burn_receipt(&state.content_key);
            let response = do_xhr_post(
                &format!("{}/api/paste/{}/burn", BASE_URL, current_id),
                receipt.to_vec(),
                |_, _| {},
            )
            .await?;
            if (200..300).contains(&response.status) {
                burn_after_read.set(true);
            }
        }
        Ok(())
    }
    .await;
    progress.set(None);
    if let Err(error) = result {
        popup_ctx
            .write()
            .show_error(t!("error-decryption-failed", error: error));
    }
}

#[component]
pub fn paste_view(id: String) -> Element {
    let id = sanitize_id(&id);
    let mut password_input = use_signal(String::new);
    let paste_content: Signal<Option<PasteContent>> = use_signal(|| None);
    let paste_id_state = use_signal(|| id.clone());
    let try_count: Signal<Option<u32>> = use_signal(|| None);
    let ttl: Signal<Option<u64>> = use_signal(|| None);
    let burn_after_read = use_signal(|| false);
    let salt: Signal<Option<Vec<u8>>> = use_signal(|| None);
    let progress: Signal<Option<ProgressState>> = use_signal(|| None);
    let mut popup_ctx = use_context::<Signal<PopupContext>>();
    let content_key: Signal<Option<[u8; 32]>> = use_signal(|| None);
    let old_password_hash: Signal<Option<[u8; 32]>> = use_signal(|| None);
    let can_change_password = use_signal(|| false);
    let mut new_password_input = use_signal(String::new);
    let mut confirm_password_input = use_signal(String::new);
    let changing_password = use_signal(|| false);
    let mut capsule_password = use_signal(String::new);

    let is_recipient_mode = use_signal(|| false);
    let needs_account_password = use_signal(|| false);
    let not_found = use_signal(|| false);
    let mut account_password_input = use_signal(String::new);
    let recipient_session: Signal<Option<RecipientKey>> = use_signal(|| None);
    let ephemerals = use_recipient_ephemerals();
    let account = use_account();
    let mode_probed = use_signal(|| false);

    // Probe the paste's auth mode on page load so the UI shows the right box
    // at once: a password prompt for password-mode pastes, or the account
    // unlock/decrypt flow for recipient-mode pastes — never both.
    use_effect({
        let mut is_recipient_mode = is_recipient_mode;
        let mut needs_account_password = needs_account_password;
        let mut not_found = not_found;
        let mut mode_probed = mode_probed;
        move || {
            if *mode_probed.read() {
                return;
            }
            let current_id = paste_id_state.read().clone();
            spawn(async move {
                let probe = do_xhr_get(
                    &format!("{}/api/paste/{}/salt", BASE_URL, current_id),
                    vec![],
                    |_, _| {},
                )
                .await;
                // The response carries the auth mode explicitly. A 404 (or an
                // undecodable body) means the paste does not exist rather than
                // "recipient mode" — never misdirect the user to the account
                // unlock flow for a missing paste.
                let recipient_mode = match &probe {
                    Ok(r) if r.status >= 200 && r.status < 300 => r
                        .body
                        .as_ref()
                        .and_then(|b| bitcode::decode::<GetSaltResponse>(b).ok())
                        .is_some_and(|decoded| decoded.mode == PasteAuthMode::Recipient),
                    Ok(r) if r.status == 404 => {
                        not_found.set(true);
                        false
                    }
                    _ => false,
                };
                is_recipient_mode.set(recipient_mode);
                if recipient_mode {
                    // A key is already available (sender ephemeral in session,
                    // or account unlocked): offer decrypt directly. Otherwise
                    // surface the account-password unlock form.
                    let has_key = ephemerals.read().iter().any(|e| e.paste_id == current_id)
                        || account.read().is_some();
                    needs_account_password.set(!has_key);
                }
                mode_probed.set(true);
            });
        }
    });

    let hash_from_url = (|| {
        let storage = web_sys::window().and_then(|w| w.session_storage().ok().flatten())?;
        let hash = storage.get_item("paste_hash").ok().flatten()?;
        let _ = storage.remove_item("paste_hash");
        let pwd = hash.strip_prefix('#').unwrap_or("").to_string();
        if pwd.is_empty() { None } else { Some(pwd) }
    })();
    if let Some(ref pwd) = hash_from_url
        && password_input.read().is_empty()
    {
        password_input.set(pwd.clone());
    }

    let fetch_and_decrypt = {
        let popup_ctx = popup_ctx;
        let is_recipient_mode2 = is_recipient_mode;
        move |_| {
            let current_id = paste_id_state.read().clone();
            let current_password = password_input.read().clone();
            // An empty password is allowed here: for recipient-mode pastes the
            // /salt probe answers 404 and we switch into the account flow.
            spawn(do_decrypt(
                current_id,
                current_password,
                popup_ctx,
                try_count,
                ttl,
                progress,
                paste_content,
                burn_after_read,
                salt,
                content_key,
                old_password_hash,
                can_change_password,
                is_recipient_mode2,
                needs_account_password,
                recipient_session,
                ephemerals,
                account,
            ));
        }
    };

    let hash_processed = use_signal(|| false);

    use_effect({
        let mut hash_processed = hash_processed;
        move || {
            if *hash_processed.read() {
                return;
            }
            let current_password = password_input.read().clone();
            if !current_password.is_empty() && hash_from_url.is_some() {
                hash_processed.set(true);
                let current_id = paste_id_state.read().clone();
                spawn(do_decrypt(
                    current_id,
                    current_password,
                    popup_ctx,
                    try_count,
                    ttl,
                    progress,
                    paste_content,
                    burn_after_read,
                    salt,
                    content_key,
                    old_password_hash,
                    can_change_password,
                    is_recipient_mode,
                    needs_account_password,
                    recipient_session,
                    ephemerals,
                    account,
                ));
            }
        }
    });

    let unlock_for_recipient = {
        let mut popup_ctx = popup_ctx;
        let mut recipient_session = recipient_session;
        let mut needs_account_password2 = needs_account_password;
        move |_| {
            let pw = account_password_input.read().clone();
            if pw.is_empty() {
                popup_ctx.write().show_error(t!("account-password-empty"));
                return;
            }
            match unlock_local_account(&pw) {
                Ok(session) => {
                    recipient_session.set(Some(RecipientKey {
                        kid: session.kid,
                        legacy_kid: kid_from_pubkey(&session.pubkey),
                        scalar: session.scalar,
                        uses_xwing_account_key: session.kid != kid_from_pubkey(&session.pubkey),
                        sender_recipient_pub: None,
                        xwing_shared_secret: None,
                    }));
                    needs_account_password2.set(false);
                    account_password_input.set(String::new());
                    let current_id = paste_id_state.read().clone();
                    spawn(do_decrypt(
                        current_id,
                        String::new(),
                        popup_ctx,
                        try_count,
                        ttl,
                        progress,
                        paste_content,
                        burn_after_read,
                        salt,
                        content_key,
                        old_password_hash,
                        can_change_password,
                        is_recipient_mode,
                        needs_account_password,
                        recipient_session,
                        ephemerals,
                        account,
                    ));
                }
                Err(e) => popup_ctx.write().show_error(e),
            }
        }
    };

    let change_password_action = move |_| {
        let current_id = paste_id_state.read().clone();
        let new_password = new_password_input.read().clone();
        let confirm = confirm_password_input.read().clone();
        let key = *content_key.read();
        let old_hash = *old_password_hash.read();
        if new_password.is_empty() {
            popup_ctx.write().show_error(t!("error-password-empty"));
            return;
        }
        if new_password != confirm {
            popup_ctx
                .write()
                .show_error(t!("error-change-password-mismatch"));
            return;
        }
        let (Some(key), Some(old_hash)) = (key, old_hash) else {
            return;
        };
        spawn(do_change_password(ChangePasswordParams {
            current_id,
            new_password,
            content_key: key,
            old_hash,
            popup_ctx,
            busy: changing_password,
            new_password_input,
            confirm_password_input,
        }));
    };

    rsx! {
        div {
            class: "max-w-2xl mx-auto px-4 py-8",
            h1 {
                class: "text-3xl font-bold text-center mb-8 tracking-tight",
                {t!("paste-view-title")}
            }

            if paste_content.read().is_none() && !*mode_probed.read() {
                div {
                    class: "mb-4 p-4 bg-surface rounded-lg text-center text-muted",
                    {t!("paste-loading")}
                }
            }

            if *not_found.read() {
                div {
                    class: "mb-4 p-4 bg-surface rounded-lg text-center text-muted",
                    {t!("paste-not-found")}
                }
            } else if *mode_probed.read() && !*is_recipient_mode.read() {
                div {
                    class: "mb-4",
                    input {
                        class: "w-full p-4 mb-2 bg-surface text-text rounded-lg border border-border focus:outline-none focus:ring-2 focus:ring-accent",
                        r#type: "password",
                        placeholder: "{t!(\"decrypt-password-placeholder\")}",
                        autocomplete: "new-password",
                        oninput: move |evt| password_input.set(evt.value()),
                        value: "{password_input}",
                    }
                    button {
                        class: "px-6 py-3 bg-accent text-bg font-semibold rounded-lg hover:bg-accent-hover focus:outline-none focus:ring-2 focus:ring-accent focus:ring-offset-2 transition-all duration-200",
                        onclick: fetch_and_decrypt,
                        {t!("decrypt-paste")}
                    }
                }
            }

            if *is_recipient_mode.read() {
                div {
                    class: "mb-4 p-4 bg-accent/15 border border-accent rounded-lg text-sm text-accent",
                    {t!("recipient-mode-notice")}
                }
            }

            if *is_recipient_mode.read() && *needs_account_password.read() {
                div {
                    class: "mb-4 p-4 bg-surface rounded-lg",
                    p {
                        class: "text-sm font-semibold mb-2",
                        {t!("recipient-unlock-title")}
                    }
                    div {
                        class: "flex flex-col sm:flex-row gap-3",
                        input {
                            class: "flex-1 p-4 bg-bg text-text rounded-lg border border-border focus:outline-none focus:ring-2 focus:ring-accent",
                            r#type: "password",
                            placeholder: "{t!(\"account-password-placeholder\")}",
                            oninput: move |evt| account_password_input.set(evt.value()),
                            value: "{account_password_input}",
                        }
                        button {
                            class: "px-6 py-3 bg-accent text-bg font-semibold rounded-lg hover:bg-accent-hover transition-all duration-200",
                            onclick: unlock_for_recipient,
                            {t!("recipient-unlock-button")}
                        }
                    }
                }
            } else if *is_recipient_mode.read() && *mode_probed.read() {
                div {
                    class: "mb-4",
                    button {
                        class: "px-6 py-3 bg-accent text-bg font-semibold rounded-lg hover:bg-accent-hover focus:outline-none focus:ring-2 focus:ring-accent focus:ring-offset-2 transition-all duration-200",
                        onclick: fetch_and_decrypt,
                        {t!("recipient-decrypt-button")}
                    }
                }
            }

            if let Some(prog) = progress.read().as_ref() {
                div {
                    class: "fixed bottom-4 right-4 z-50 w-[calc(100vw-2rem)] max-w-md p-4 bg-surface border border-border rounded-xl shadow-2xl",
                    role: "status",
                    aria_live: "polite",
                    div { class: "flex items-start justify-between gap-4",
                        div { class: "text-sm font-semibold text-text", "{prog.status}" }
                        span { class: "shrink-0 text-sm font-mono text-accent", "{prog.progress:.0}%" }
                    }
                    div { class: "mt-3 w-full bg-elevated rounded-full h-2 overflow-hidden", role: "progressbar", aria_label: "Current paste step progress", aria_valuemin: "0", aria_valuemax: "100", aria_valuenow: format!("{:.0}", prog.progress),
                        div {
                            class: "bg-accent h-full rounded-full transition-all duration-150",
                            style: "width: {prog.progress.clamp(0.0, 100.0)}%"
                        }
                    }
                }
            }

            div {
                class: "text-center text-muted my-4",
                match *try_count.read() {
                    Some(count) if count > 0 => rsx! { p { {t!("tries-left", count: count)} } },
                    _ => rsx! { Fragment {} },
                },
                match *ttl.read() {
                    Some(time) if time < u64::MAX => rsx! { p { {t!("time-left", time: time)} } },
                    _ => rsx! { Fragment {} },
                },
                {if *burn_after_read.read() {
                    rsx! { p { class: "text-accent font-semibold", {t!("burn-notice")} } }
                } else {
                    rsx! { Fragment {} }
                }}
            }

            {
                match &*paste_content.read() {
                    Some(PasteContent { bytes, data_type, filename, content_type, allow_download, bundle, capsule: _ }) => {
                        let id = paste_id_state.read().clone();
                        let origin = web_sys::window()
                            .and_then(|w| w.location().origin().ok())
                            .unwrap_or_else(|| BASE_URL.to_string());
                        let paste_url = format!("{}/paste/{}", origin, id);
                        match data_type {
                            DataType::Text => {
                                let text_content = String::from_utf8_lossy(bytes).to_string();
                                let text_for_copy = text_content.clone();
                                rsx! {
                                    div {
                                        class: "bg-surface p-6 rounded-lg shadow-lg",
                                        div {
                                            class: "flex justify-between items-center mb-4",
                                            h2 {
                                                class: "text-xl font-semibold",
                                                {t!("paste-id", id: id)}
                                            }
                                            button {
                                                class: "px-4 py-2 bg-accent text-bg font-semibold rounded-lg hover:bg-accent-hover focus:outline-none focus:ring-2 focus:ring-accent focus:ring-offset-2 transition-all duration-200 text-sm",
                                                onclick: move |_| {
                                                    if let Err(e) = copy_to_clipboard(&text_for_copy) {
                                                        popup_ctx.write().show_error(&e);
                                                    } else {
                                                        popup_ctx.write().show_success(t!("copy-success"));
                                                    }
                                                },
                                                {t!("copy-clipboard")}
                                            }
                                        }
                                        pre {
                                            class: "bg-bg p-4 rounded-md text-left whitespace-pre-wrap break-words overflow-auto text-text-secondary",
                                            {text_content}
                                        }
                                    }
                                }
                            },
                            DataType::File => {
                                let owned_id = id.clone();
                                let owned_filename = filename.clone();
                                let owned_content_type = content_type.clone();
                                if is_previewable(content_type.as_deref()) {
                                    let preview_bytes = bytes.to_vec();
                                    rsx! {
                                        div {
                                            class: "bg-surface p-6 rounded-lg shadow-lg text-center",
                                            h2 {
                                                class: "text-xl font-semibold mb-4",
                                                {t!("file-preview")}
                                            }
                                            div {
                                                class: "mb-4 flex justify-center",
                                                {
                                                    let ct = content_type.clone().unwrap_or_default();
                                                    if ct.starts_with("image/") {
                                                        let b64_content = general_purpose::STANDARD.encode(&preview_bytes);
                                                        let data_url = format!("data:{};base64,{}", ct, b64_content);
                                                        rsx!{
                                                            img {
                                                                class: "max-w-full h-auto rounded-lg mx-auto",
                                                                src: "{data_url}"
                                                            }
                                                        }
                                                    } else if ct.starts_with("video/") {
                                                        let b64_content = general_purpose::STANDARD.encode(&preview_bytes);
                                                        let data_url = format!("data:{};base64,{}", ct, b64_content);
                                                        rsx!{
                                                            video {
                                                                class: "max-w-full h-auto rounded-lg mx-auto",
                                                                src: "{data_url}",
                                                                controls: true,
                                                            }
                                                        }
                                                    } else if ct.starts_with("audio/") {
                                                        let b64_content = general_purpose::STANDARD.encode(&preview_bytes);
                                                        let data_url = format!("data:{};base64,{}", ct, b64_content);
                                                        rsx!{
                                                            audio {
                                                                class: "w-full",
                                                                src: "{data_url}",
                                                                controls: true,
                                                            }
                                                        }
                                                    } else if ct == "application/pdf" {
                                                        let b64_content = general_purpose::STANDARD.encode(&preview_bytes);
                                                        let data_url = format!("data:{};base64,{}", ct, b64_content);
                                                        rsx!{
                                                            iframe {
                                                                class: "w-full h-96 rounded-lg",
                                                                src: "{data_url}",
                                                            }
                                                        }
                                                    } else {
                                                        rsx!{
                                                            pre {
                                                                class: "bg-bg p-4 rounded-md text-left whitespace-pre-wrap break-words overflow-auto text-text-secondary",
                                                                {String::from_utf8_lossy(bytes).to_string()}
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            div {
                                                class: "flex justify-center gap-3",
                                                button {
                                                    class: "px-6 py-3 bg-accent text-bg font-semibold rounded-lg hover:bg-accent-hover focus:outline-none focus:ring-2 focus:ring-accent focus:ring-offset-2 transition-all duration-200",
                                                    onclick: {
                                                        let url = paste_url.clone();
                                                        move |_| {
                                                            if let Err(e) = copy_to_clipboard(&url) {
                                                                popup_ctx.write().show_error(&e);
                                                            } else {
                                                                popup_ctx.write().show_success(t!("copy-success"));
                                                            }
                                                        }
                                                    },
                                                    {t!("copy-clipboard")}
                                                }
                                                if *allow_download {
                                                    button {
                                                        class: "px-6 py-3 bg-success text-bg font-semibold rounded-lg hover:bg-accent-hover focus:outline-none focus:ring-2 focus:ring-accent focus:ring-offset-2 transition-all duration-200",
                                                        onclick: move |_| {
                                                            match download_file(preview_bytes.clone(), owned_filename.clone().unwrap_or(owned_id.clone()), owned_content_type.clone()) {
                                                                Ok(_) => {}
                                                                Err(e) => {
                                                                    popup_ctx.write().show_error(&e);
                                                                }
                                                            }
                                                        },
                                                        {t!("download-file")}
                                                    }
                                                }
                                            }
                                        }
                                    }
                                } else {
                                    let dl_bytes = bytes.to_vec();
                                    rsx! {
                                        div {
                                            class: "bg-surface p-6 rounded-lg shadow-lg text-center",
                                            h2 {
                                                class: "text-xl font-semibold mb-4",
                                                {t!("file-ready-download")}
                                            }
                                            p {
                                                class: "mb-4 text-muted",
                                                {t!("paste-id", id: id)}
                                            }
                                            div {
                                                class: "flex justify-center gap-3",
                                                button {
                                                    class: "px-6 py-3 bg-accent text-bg font-semibold rounded-lg hover:bg-accent-hover focus:outline-none focus:ring-2 focus:ring-accent focus:ring-offset-2 transition-all duration-200",
                                                    onclick: {
                                                        let url = paste_url.clone();
                                                        move |_| {
                                                            if let Err(e) = copy_to_clipboard(&url) {
                                                                popup_ctx.write().show_error(&e);
                                                            } else {
                                                                popup_ctx.write().show_success(t!("copy-success"));
                                                            }
                                                        }
                                                    },
                                                    {t!("copy-clipboard")}
                                                }
                                                if *allow_download {
                                                    button {
                                                        class: "px-6 py-3 bg-success text-bg font-semibold rounded-lg hover:bg-accent-hover focus:outline-none focus:ring-2 focus:ring-accent focus:ring-offset-2 transition-all duration-200",
                                                        onclick: move |_| {
                                                            match download_file(dl_bytes.clone(), owned_filename.clone().unwrap_or(owned_id.clone()), owned_content_type.clone()) {
                                                                Ok(_) => {}
                                                                Err(e) => {
                                                                    popup_ctx.write().show_error(&e);
                                                                }
                                                            }
                                                        },
                                                        {t!("download-file")}
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            },
                            DataType::Bundle => {
                                let owned_id = id.clone();
                                let owned_url = paste_url.clone();
                                if let Some(state) = bundle.clone() {
                                    let manifest = &state.manifest;
                                    let mut dirs = std::collections::BTreeSet::new();
                                    for directory in &manifest.directories {
                                        dirs.insert(directory.clone());
                                    }
                                    for file in &manifest.files {
                                        let mut cursor = 0usize;
                                        while let Some(position) = file.path[cursor..].find('/') {
                                            let end = cursor + position;
                                            dirs.insert(file.path[..end].to_string());
                                            cursor = end + 1;
                                        }
                                    }
                                    let mut entries: Vec<(String, bool, u64, String)> = dirs
                                        .into_iter()
                                        .map(|directory| (format!("{directory}/"), true, 0, String::new()))
                                        .collect();
                                    entries.extend(manifest.files.iter().map(|file| {
                                        (
                                            file.path.clone(),
                                            false,
                                            file.size,
                                            file.content_type.clone(),
                                        )
                                    }));
                                    entries.sort_by(|a, b| a.0.cmp(&b.0));
                                    let total_size = manifest.total_uncompressed_size;
                                    let file_count = manifest.files.len();
                                    rsx! {
                                        div {
                                            class: "bg-surface p-6 rounded-lg shadow-lg",
                                            h2 {
                                                class: "text-xl font-semibold mb-2",
                                                {t!("bundle-title")}
                                            }
                                            p {
                                                class: "text-muted text-sm mb-4",
                                                {t!("bundle-summary", id: id.clone(), files: file_count, size: format_size(total_size))}
                                            }
                                            div {
                                                class: "bg-bg rounded-md p-3 mb-4 max-h-96 overflow-auto text-left",
                                                for (path, is_dir, size, content_type) in entries {
                                                    div {
                                                        key: "{path}",
                                                        class: format!("flex items-center justify-between gap-3 py-1 {}", if is_dir { "text-accent font-semibold" } else { "text-text-secondary" }),
                                                        style: format!("padding-left: {}px", path.trim_end_matches('/').matches('/').count() * 16),
                                                        if is_dir {
                                                            span { "{path}" }
                                                        } else {
                                                            span { class: "truncate", "{path}" }
                                                            div {
                                                                class: "flex items-center gap-2 shrink-0",
                                                                span { class: "text-xs text-muted", "{format_size(size)}" }
                                                                if *allow_download {
                                                                    button {
                                                                        class: "px-2 py-1 bg-accent text-bg text-xs font-semibold rounded hover:bg-accent-hover",
                                                                        onclick: {
                                                                            let state = state.clone();
                                                                            let current_id = owned_id.clone();
                                                                            let path = path.clone();
                                                                            move |_| {
                                                                                spawn(download_bundle_payload(
                                                                                    current_id.clone(),
                                                                                    state.clone(),
                                                                                    Some(path.clone()),
                                                                                    popup_ctx,
                                                                                    progress,
                                                                                    burn_after_read,
                                                                                ));
                                                                            }
                                                                        },
                                                                        {t!("download-file")}
                                                                    }
                                                                }
                                                                span { class: "hidden", "{content_type}" }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            div {
                                                class: "flex justify-center gap-3 flex-wrap",
                                                button {
                                                    class: "px-6 py-3 bg-accent text-bg font-semibold rounded-lg hover:bg-accent-hover focus:outline-none focus:ring-2 focus:ring-accent focus:ring-offset-2 transition-all duration-200",
                                                    onclick: {
                                                        let url = owned_url.clone();
                                                        move |_| {
                                                            if let Err(e) = copy_to_clipboard(&url) {
                                                                popup_ctx.write().show_error(&e);
                                                            } else {
                                                                popup_ctx.write().show_success(t!("copy-success"));
                                                            }
                                                        }
                                                    },
                                                    {t!("copy-clipboard")}
                                                }
                                                if *allow_download {
                                                    button {
                                                        class: "px-6 py-3 bg-success text-bg font-semibold rounded-lg hover:bg-accent-hover focus:outline-none focus:ring-2 focus:ring-accent focus:ring-offset-2 transition-all duration-200",
                                                        onclick: {
                                                            let state = state.clone();
                                                            let current_id = owned_id.clone();
                                                            move |_| {
                                                                spawn(download_bundle_payload(
                                                                    current_id.clone(),
                                                                    state.clone(),
                                                                    None,
                                                                    popup_ctx,
                                                                    progress,
                                                                    burn_after_read,
                                                                ));
                                                            }
                                                        },
                                                        {t!("download-all")}
                                                    }
                                                }
                                            }
                                        }
                                    }
                                } else {
                                    rsx! {
                                        div {
                                            class: "bg-surface p-6 rounded-lg text-center text-muted",
                                            {t!("bundle-unavailable")}
                                        }
                                    }
                                }
                            },
                        }
                    },
                    None => rsx! {
                        div {
                            class: "text-center text-muted",
                            {if *is_recipient_mode.read() {
                                t!("recipient-mode-notice")
                            } else {
                                t!("enter-password-desc")
                            }}
                        }
                    }
                }
            }

            {
                let capsule_state = paste_content
                    .read()
                    .as_ref()
                    .and_then(|content| {
                        if content.allow_download {
                            content.capsule.clone()
                        } else {
                            None
                        }
                    });
                if let Some(state) = capsule_state {
                    let current_id = paste_id_state.read().clone();
                    let state_download = state.clone();
                    let id_download = current_id.clone();
                    let mut popup_for_download = popup_ctx;
                    let id_save = current_id.clone();
                    let state_save = state;
                    let mut popup_for_save = popup_ctx;
                    rsx! {
                        div {
                            class: "bg-surface p-6 rounded-lg shadow-lg mt-6",
                            h2 {
                                class: "text-xl font-semibold mb-2",
                                {t!("paste-capsule-title")}
                            }
                            p {
                                class: "text-muted text-sm mb-4",
                                {t!("paste-capsule-desc")}
                            }
                            div {
                                class: "flex flex-col sm:flex-row gap-2",
                                input {
                                    class: "flex-1 p-3 bg-bg text-text rounded-lg border border-border focus:outline-none focus:ring-2 focus:ring-accent",
                                    id: "paste-capsule-password",
                                    r#type: "password",
                                    placeholder: "{t!(\"paste-capsule-password-placeholder\")}",
                                    value: "{capsule_password}",
                                    oninput: move |evt| capsule_password.set(evt.value()),
                                }
                                button {
                                    class: "px-4 py-3 bg-accent text-bg font-semibold rounded-lg hover:bg-accent-hover transition-colors",
                                    id: "paste-download-capsule",
                                    onclick: move |_| {
                                        let password = capsule_password.read().clone();
                                        if password.is_empty() {
                                            popup_for_download.write().show_error(t!("error-password-empty"));
                                            return;
                                        }
                                        spawn(download_paste_capsule(
                                            id_download.clone(),
                                            state_download.clone(),
                                            password,
                                            false,
                                            popup_for_download,
                                            progress,
                                            burn_after_read,
                                        ));
                                    },
                                    {t!("paste-download-capsule")}
                                }
                                button {
                                    class: "px-4 py-3 bg-elevated text-text font-semibold rounded-lg border border-border hover:border-accent transition-colors",
                                    id: "paste-save-local-capsule",
                                    onclick: move |_| {
                                        let password = capsule_password.read().clone();
                                        if password.is_empty() {
                                            popup_for_save.write().show_error(t!("error-password-empty"));
                                            return;
                                        }
                                        spawn(download_paste_capsule(
                                            id_save.clone(),
                                            state_save.clone(),
                                            password,
                                            true,
                                            popup_for_save,
                                            progress,
                                            burn_after_read,
                                        ));
                                    },
                                    {t!("paste-save-local-capsule")}
                                }
                            }
                        }
                    }
                } else {
                    rsx! {}
                }
            }

            {if *can_change_password.read() {
                rsx! {
                    div {
                        class: "bg-surface p-6 rounded-lg shadow-lg mt-6",
                        h2 {
                            class: "text-xl font-semibold mb-2",
                            {t!("change-password-title")}
                        }
                        p {
                            class: "text-muted text-sm mb-4",
                            {t!("change-password-desc")}
                        }
                        div {
                            class: "space-y-3",
                            input {
                                class: "w-full p-4 bg-bg text-text rounded-lg border border-border focus:outline-none focus:ring-2 focus:ring-accent",
                                r#type: "password",
                                placeholder: "{t!(\"change-password-new-placeholder\")}",
                                autocomplete: "new-password",
                                oninput: move |evt| new_password_input.set(evt.value()),
                                value: "{new_password_input}",
                            }
                            input {
                                class: "w-full p-4 bg-bg text-text rounded-lg border border-border focus:outline-none focus:ring-2 focus:ring-accent",
                                r#type: "password",
                                placeholder: "{t!(\"change-password-confirm-placeholder\")}",
                                autocomplete: "new-password",
                                oninput: move |evt| confirm_password_input.set(evt.value()),
                                value: "{confirm_password_input}",
                            }
                            button {
                                class: "px-6 py-3 bg-accent text-bg font-semibold rounded-lg hover:bg-accent-hover focus:outline-none focus:ring-2 focus:ring-accent focus:ring-offset-2 transition-all duration-200 disabled:opacity-50",
                                disabled: *changing_password.read(),
                                onclick: change_password_action,
                                {t!("change-password-button")}
                            }
                        }
                    }
                }
            } else {
                rsx! { Fragment {} }
            }}
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn do_decrypt(
    current_id: String,
    current_password: String,
    mut popup_ctx: Signal<PopupContext>,
    mut try_count: Signal<Option<u32>>,
    mut ttl: Signal<Option<u64>>,
    mut progress: Signal<Option<ProgressState>>,
    mut paste_content: Signal<Option<PasteContent>>,
    mut burn_after_read: Signal<bool>,
    mut salt: Signal<Option<Vec<u8>>>,
    mut content_key: Signal<Option<[u8; 32]>>,
    mut old_password_hash: Signal<Option<[u8; 32]>>,
    mut can_change_password: Signal<bool>,
    mut is_recipient_mode: Signal<bool>,
    mut needs_account_password: Signal<bool>,
    recipient_session: Signal<Option<RecipientKey>>,
    ephemerals: Signal<Vec<RecipientEphemeral>>,
    account: Signal<Option<AccountSession>>,
) {
    progress.set(Some(ProgressState {
        status: t!("progress-downloading-metadata"),
        progress: 0.0,
    }));
    can_change_password.set(false);
    needs_account_password.set(false);

    let salt_result = do_xhr_get(
        &format!("{}/api/paste/{}/salt", BASE_URL, current_id),
        vec![],
        |loaded, total| {
            if total > 0 {
                let percent = (loaded as f32 / total as f32) * 100.0;
                let status_text = format!(
                    "{} · {:.1} / {:.1} MiB",
                    t!("progress-downloading-percent", percent: format!("{percent:.0}")),
                    loaded as f32 / 1_048_576.0,
                    total as f32 / 1_048_576.0
                );
                progress.set(Some(ProgressState {
                    status: status_text,
                    progress: percent,
                }));
            }
        },
    )
    .await;

    // The salt probe answers 200 with an explicit auth mode: `Recipient`
    // pastes route through the account/challenge flow, `Password` pastes
    // continue below. Any other status (404 etc.) falls through to the
    // generic error handling.
    let salt_info = match &salt_result {
        Ok(response) if response.status >= 200 && response.status < 300 => response
            .body
            .as_ref()
            .and_then(|b| bitcode::decode::<GetSaltResponse>(b).ok()),
        _ => None,
    };
    let is_recipient_mode_salt = salt_info
        .as_ref()
        .is_some_and(|decoded| decoded.mode == PasteAuthMode::Recipient);
    if is_recipient_mode_salt {
        is_recipient_mode.set(true);
        let paste_kid = salt_info
            .as_ref()
            .and_then(|decoded| decoded.recipient.as_ref())
            .map(|recipient| recipient.kid);
        let recipient_key = if let Some(paste_kid) = paste_kid {
            // 1. Sender reopening: ephemeral key held for this session.
            let from_ephemeral = ephemerals
                .read()
                .iter()
                .find(|e| e.paste_id == current_id)
                .map(|e| RecipientKey {
                    kid: e.recipient_kid,
                    legacy_kid: e.recipient_kid,
                    scalar: e.ephemeral_priv,
                    uses_xwing_account_key: false,
                    sender_recipient_pub: Some(e.recipient_pub),
                    xwing_shared_secret: e.xwing_shared_secret,
                })
                .and_then(|key| key.for_paste(paste_kid));
            from_ephemeral
                // 2. Account already unlocked.
                .or_else(|| {
                    account.read().clone().and_then(|a| {
                        RecipientKey {
                            kid: a.kid,
                            legacy_kid: kid_from_pubkey(&a.pubkey),
                            scalar: a.scalar,
                            uses_xwing_account_key: a.kid != kid_from_pubkey(&a.pubkey),
                            sender_recipient_pub: None,
                            xwing_shared_secret: None,
                        }
                        .for_paste(paste_kid)
                    })
                })
                // 3. Unlocked explicitly for this paste view.
                .or_else(|| {
                    recipient_session
                        .read()
                        .as_ref()
                        .and_then(|key| key.for_paste(paste_kid))
                })
        } else {
            // Multi-recipient paste: try any unlocked account; the server
            // verifies the account against the recipient table.
            account
                .read()
                .clone()
                .map(|a| RecipientKey {
                    kid: a.kid,
                    legacy_kid: kid_from_pubkey(&a.pubkey),
                    scalar: a.scalar,
                    uses_xwing_account_key: a.kid != kid_from_pubkey(&a.pubkey),
                    sender_recipient_pub: None,
                    xwing_shared_secret: None,
                })
                .or_else(|| *recipient_session.read())
        };
        let Some(key) = recipient_key else {
            needs_account_password.set(true);
            progress.set(None);
            return;
        };
        return do_recipient_decrypt(
            &current_id,
            key,
            popup_ctx,
            try_count,
            ttl,
            progress,
            paste_content,
            burn_after_read,
            content_key,
            can_change_password,
            recipient_session,
        )
        .await;
    }

    let salt_bytes = match salt_result {
        Ok(response) => {
            if response.status >= 200 && response.status < 300 {
                if let Some(body) = response.body {
                    match bitcode::decode::<GetSaltResponse>(&body) {
                        Ok(decoded) => match decoded.salt {
                            Some(raw_salt) => {
                                salt.set(Some(raw_salt.clone()));
                                raw_salt
                            }
                            None => {
                                popup_ctx
                                    .write()
                                    .show_error(t!("error-decode-salt-failed", error: t!("recipient-mode-notice")));
                                progress.set(None);
                                return;
                            }
                        },
                        Err(e) => {
                            popup_ctx
                                .write()
                                .show_error(t!("error-decode-salt-failed", error: e.to_string()));
                            progress.set(None);
                            return;
                        }
                    }
                } else {
                    popup_ctx
                        .write()
                        .show_error(t!("error-empty-salt-response"));
                    progress.set(None);
                    return;
                }
            } else {
                popup_ctx
                    .write()
                    .show_error(t!("error-get-salt-failed", status: response.status.to_string()));
                progress.set(None);
                return;
            }
        }
        Err(e) => {
            popup_ctx
                .write()
                .show_error(t!("error-salt-request-failed", error: e));
            progress.set(None);
            return;
        }
    };

    // We only reach here for password-mode pastes (recipient pastes answer
    // the salt probe above), so a password is required now.
    if current_password.is_empty() {
        popup_ctx.write().show_error(t!("error-password-empty"));
        progress.set(None);
        return;
    }

    progress.set(Some(ProgressState {
        status: t!("progress-deriving-key"),
        progress: 0.0,
    }));
    sleep_ms(0).await;

    // Derive the KEK and validation key from the password. The KEK later
    // unwraps the content key that arrives with the ciphertext; the
    // validation key produces the hash the server checks before streaming.
    let (kek, validation_key) = match derive_keys(&current_password, &salt_bytes) {
        Ok(kv) => kv,
        Err(e) => {
            popup_ctx
                .write()
                .show_error(t!("error-key-derivation-failed", error: e));
            progress.set(None);
            return;
        }
    };
    progress.set(Some(ProgressState {
        status: t!("progress-deriving-key"),
        progress: 100.0,
    }));
    sleep_ms(0).await;

    let password_hash = compute_password_hash(&validation_key, &salt_bytes);
    let encoded_hash = general_purpose::STANDARD.encode(password_hash);

    // Probe the frame with a tiny range request first. Protocol v2 pastes
    // carry encrypted metadata and use the streaming bundle path; legacy
    // pastes continue through the existing range-download code below.
    let probe_headers = vec![
        ("X-Password-Hash".to_string(), encoded_hash.clone()),
        ("Range".to_string(), "bytes=0-0".to_string()),
    ];
    if let Ok(probe) = fetch_stream(
        &format!("{}/api/paste/{}/data", BASE_URL, current_id),
        &probe_headers,
    )
    .await
    {
        if probe.status == 401 {
            let body = read_all_remaining(&probe.reader).await.unwrap_or_default();
            if let Ok(attempt) = bitcode::decode::<FailedAttempt>(&body) {
                try_count.set(Some(attempt.try_count));
                ttl.set(Some(attempt.ttl));
            }
            popup_ctx.write().show_error(t!(
                "error-get-paste-failed",
                status: probe.status.to_string()
            ));
            progress.set(None);
            return;
        }
        if (200..300).contains(&probe.status) {
            let mut pending = Vec::new();
            if let Ok(frame_bytes) = read_frame_from_stream(&probe.reader, &mut pending).await
                && let Ok(
                    VersionedPasteFrame::V2 { header, .. }
                    | VersionedPasteFrame::Capsule { header, .. },
                ) = split_versioned_paste_frame(&frame_bytes)
            {
                let auth = BundleAuthState::Password { password_hash };
                let opened = match open_v2_bundle(&header, Some(&kek), None) {
                    Ok(value) => value,
                    Err(error) => {
                        popup_ctx.write().show_error(t!(
                            "error-decryption-failed",
                            error: error
                        ));
                        progress.set(None);
                        return;
                    }
                };
                let (cek, manifest, manifest_hash) = opened;
                let single = manifest.kind == BundleKind::Text || manifest.files.len() == 1;
                if single {
                    let full_headers = vec![("X-Password-Hash".to_string(), encoded_hash.clone())];
                    let full = match fetch_stream(
                        &format!("{}/api/paste/{}/data", BASE_URL, current_id),
                        &full_headers,
                    )
                    .await
                    {
                        Ok(fetch) if (200..300).contains(&fetch.status) => fetch,
                        _ => {
                            popup_ctx
                                .write()
                                .show_error(t!("error-get-paste-failed", status: "data"));
                            progress.set(None);
                            return;
                        }
                    };
                    let mut full_pending = Vec::new();
                    let frame_bytes =
                        match read_frame_from_stream(&full.reader, &mut full_pending).await {
                            Ok(bytes) => bytes,
                            Err(error) => {
                                popup_ctx.write().show_error(t!(
                                    "error-decryption-failed",
                                    error: error
                                ));
                                progress.set(None);
                                return;
                            }
                        };
                    let full_header = match split_versioned_paste_frame(&frame_bytes) {
                        Ok(VersionedPasteFrame::V2 { header, .. })
                        | Ok(VersionedPasteFrame::Capsule { header, .. }) => header,
                        _ => {
                            popup_ctx.write().show_error(t!(
                                "error-decryption-failed",
                                error: "Paste format changed"
                            ));
                            progress.set(None);
                            return;
                        }
                    };
                    let (cek, manifest, manifest_hash) =
                        match open_v2_bundle(&full_header, Some(&kek), None) {
                            Ok(value) => value,
                            Err(error) => {
                                popup_ctx.write().show_error(t!(
                                    "error-decryption-failed",
                                    error: error
                                ));
                                progress.set(None);
                                return;
                            }
                        };
                    handle_v2_bundle(
                        &current_id,
                        full_header,
                        full.reader,
                        full_pending,
                        cek,
                        manifest,
                        manifest_hash,
                        auth,
                        Some(password_hash),
                        popup_ctx,
                        try_count,
                        ttl,
                        progress,
                        paste_content,
                        burn_after_read,
                        content_key,
                        Some(old_password_hash),
                        can_change_password,
                        recipient_session,
                    )
                    .await;
                } else {
                    handle_v2_bundle(
                        &current_id,
                        header,
                        probe.reader,
                        pending,
                        cek,
                        manifest,
                        manifest_hash,
                        auth,
                        Some(password_hash),
                        popup_ctx,
                        try_count,
                        ttl,
                        progress,
                        paste_content,
                        burn_after_read,
                        content_key,
                        Some(old_password_hash),
                        can_change_password,
                        recipient_session,
                    )
                    .await;
                }
                return;
            }
        }
    }

    progress.set(Some(ProgressState {
        status: t!("progress-downloading-content"),
        progress: 0.0,
    }));

    let content_result = do_xhr_get(
        &format!("{}/api/paste/{}/data", BASE_URL, current_id),
        vec![("X-Password-Hash".to_string(), encoded_hash)],
        |loaded, total| {
            if total > 0 {
                let percent = (loaded as f32 / total as f32) * 100.0;
                let status_text = format!(
                    "{} · {:.1} / {:.1} MiB",
                    t!("progress-downloading-percent", percent: format!("{percent:.0}")),
                    loaded as f32 / 1_048_576.0,
                    total as f32 / 1_048_576.0
                );
                progress.set(Some(ProgressState {
                    status: status_text,
                    progress: percent,
                }));
            } else if loaded > 0 {
                let status_text =
                    t!("progress-downloading-kb", kb: format!("{:.1}", loaded as f32 / 1024.0));
                progress.set(Some(ProgressState {
                    status: status_text,
                    progress: 0.0,
                }));
            }
        },
    )
    .await;

    match content_result {
        Ok(response) => {
            if response.status >= 200 && response.status < 300 {
                if let Some(body) = response.body {
                    // The body is a length-prefixed metadata frame carrying the
                    // password-wrapped content key, followed by the ciphertext.
                    let (frame_header, xchacha_nonce, ciphertext, blake3_integrity) =
                        match split_paste_frame_with_nonce(&body) {
                            Ok((header, nonce, _kem, ciphertext, blake3_integrity)) => {
                                (header, nonce, ciphertext, blake3_integrity)
                            }
                            Err(e) => {
                                popup_ctx
                                    .write()
                                    .show_error(t!("error-decryption-failed", error: e));
                                progress.set(None);
                                return;
                            }
                        };
                    if !blake3_integrity {
                        popup_ctx.write().show_error(
                            "Security notice: this legacy paste predates authenticated file-completeness checks.",
                        );
                    }
                    // Envelope pastes: unwrap the CEK from the frame's metadata.
                    // Legacy pastes have no envelope: the derived KEK IS the key.
                    let encryption_key = match frame_header.key.clone() {
                        Some(envelope) => {
                            match unwrap_content_key(
                                &envelope.wrapped_key,
                                &envelope.wrap_nonce,
                                &kek,
                            ) {
                                Ok(ck) => ck,
                                Err(e) => {
                                    popup_ctx
                                        .write()
                                        .show_error(t!("error-decryption-failed", error: e));
                                    progress.set(None);
                                    return;
                                }
                            }
                        }
                        None => kek,
                    };
                    let content = match validate_integrity_frame(
                        &frame_header,
                        &current_id,
                        blake3_integrity,
                        xchacha_nonce,
                        &encryption_key,
                        ciphertext,
                    ) {
                        Ok(result) => result,
                        Err(e) => {
                            popup_ctx
                                .write()
                                .show_error(t!("error-decryption-failed", error: e));
                            progress.set(None);
                            return;
                        }
                    };
                    let (content, expected_plaintext_hash) = content;
                    content_key.set(Some(encryption_key));
                    old_password_hash.set(Some(password_hash));
                    try_count.set(Some(frame_header.try_count));
                    ttl.set(Some(frame_header.ttl));
                    burn_after_read.set(frame_header.burn_after_read);
                    let paste_total_chunks = frame_header.total_chunks;
                    let header_nonce = frame_header.nonce;
                    let header_burn_after_read = frame_header.burn_after_read;

                    let plaintext_size = match get_plaintext_size(paste_total_chunks, content.len())
                    {
                        Ok(s) => s,
                        Err(e) => {
                            popup_ctx
                                .write()
                                .show_error(t!("error-decryption-failed", error: e.to_string()));
                            progress.set(None);
                            return;
                        }
                    };

                    let mut plaintext = Vec::with_capacity(plaintext_size);
                    let mut plaintext_hasher = Blake3Hasher::new();
                    progress.set(Some(ProgressState {
                        status: format!(
                            "{} · 0.0 / {:.1} MiB",
                            t!("progress-decrypting-percent", percent: "0"),
                            plaintext_size as f64 / 1_048_576.0
                        ),
                        progress: 0.0,
                    }));
                    sleep_ms(0).await;
                    let mut last_progress_update_ms = now_ms();
                    let result: Result<(), String> = async {
                        for i in 0..paste_total_chunks {
                            let (start, end) = get_chunk_bounds(paste_total_chunks, i, content.len());
                            let previous_len = plaintext.len();
                            match xchacha_nonce { Some(nonce) => ContentCipherKind::XChaCha20Poly1305.decrypt_chunk(&encryption_key, &nonce, i, &content[start..end], &mut plaintext)?, None => ContentCipherKind::ChaCha20Poly1305.decrypt_chunk(&encryption_key, &header_nonce, i, &content[start..end], &mut plaintext)? };
                            if expected_plaintext_hash.is_some() {
                                plaintext_hasher.absorb(&plaintext[previous_len..]).map_err(|e| format!("BLAKE3 hashing failed: {e}"))?;
                            }
                            let current_ms = now_ms();
                            if current_ms - last_progress_update_ms >= PROGRESS_DEBOUNCE_MS
                                || i + 1 == paste_total_chunks
                            {
                                last_progress_update_ms = current_ms;
                                let percent = ((i + 1) as f32 / paste_total_chunks as f32) * 100.0;
                                progress.set(Some(ProgressState {
                                    status: format!(
                                        "{} · {:.1} / {:.1} MiB",
                                        t!("progress-decrypting-percent", percent: format!("{percent:.0}")),
                                        plaintext.len() as f64 / 1_048_576.0,
                                        plaintext_size as f64 / 1_048_576.0
                                    ),
                                    progress: percent,
                                }));
                                sleep_ms(0).await;
                            }
                        }
                        if let Some(expected) = expected_plaintext_hash {
                            let mut actual = [0u8; 32];
                            plaintext_hasher.squeeze(&mut actual).map_err(|e| format!("BLAKE3 hashing failed: {e}"))?;
                            if actual != expected {
                                plaintext.zeroize();
                                return Err("Decrypted content does not match its BLAKE3 commitment".to_string());
                            }
                        }
                        Ok(())
                    }.await;

                    match result {
                        Ok(()) => {
                            if header_burn_after_read {
                                progress.set(Some(ProgressState {
                                    status: t!("burn-progress"),
                                    progress: 0.0,
                                }));
                                let receipt = compute_burn_receipt(&encryption_key);
                                let burn_result = do_xhr_post(
                                    &format!("{}/api/paste/{}/burn", BASE_URL, current_id),
                                    receipt.to_vec(),
                                    |_, _| {},
                                )
                                .await;
                                match burn_result {
                                    Ok(r) if r.status >= 200 && r.status < 300 => {
                                        popup_ctx.write().show_error(t!("burn-complete"));
                                    }
                                    Ok(r) if r.status == 410 => {
                                        // already burned
                                    }
                                    _ => {}
                                }
                            }
                            can_change_password.set(!header_burn_after_read);
                            paste_content.set(Some(PasteContent {
                                bytes: plaintext,
                                data_type: frame_header.data_type,
                                filename: frame_header.filename,
                                content_type: frame_header.content_type,
                                allow_download: frame_header.allow_download,
                                bundle: None,
                                capsule: None,
                            }));
                            progress.set(None);
                        }
                        Err(e) => {
                            plaintext.zeroize();
                            popup_ctx
                                .write()
                                .show_error(t!("error-decryption-failed", error: e.to_string()));
                            progress.set(None);
                        }
                    }
                } else {
                    popup_ctx.write().show_error(t!("error-empty-response"));
                    progress.set(None);
                }
            } else {
                popup_ctx
                    .write()
                    .show_error(t!("error-get-paste-failed", status: response.status.to_string()));
                progress.set(None);
                if let Some(body) = response.body
                    && let Ok(attempt) = bitcode::decode::<FailedAttempt>(&body)
                {
                    try_count.set(Some(attempt.try_count));
                    ttl.set(Some(attempt.ttl));
                }
            }
        }
        Err(e) => {
            popup_ctx
                .write()
                .show_error(t!("error-send-request-failed", error: e));
            progress.set(None);
        }
    }
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Recipient-mode decryption: prove ownership of the recipient account (or
/// hold the sender's ephemeral key), then open the CEK via ECDH symmetry.
#[allow(clippy::too_many_arguments)]
async fn do_recipient_decrypt(
    current_id: &str,
    key: RecipientKey,
    mut popup_ctx: Signal<PopupContext>,
    mut try_count: Signal<Option<u32>>,
    mut ttl: Signal<Option<u64>>,
    mut progress: Signal<Option<ProgressState>>,
    mut paste_content: Signal<Option<PasteContent>>,
    mut burn_after_read: Signal<bool>,
    mut content_key: Signal<Option<[u8; 32]>>,
    mut can_change_password: Signal<bool>,
    mut recipient_session: Signal<Option<RecipientKey>>,
) {
    progress.set(Some(ProgressState {
        status: t!("recipient-authenticating"),
        progress: 0.0,
    }));

    let data_url = format!("{}/api/paste/{}/data", BASE_URL, current_id);

    // Round 1: fetch a single-use challenge sealed to the paste's stored
    // recipient public key, then present the solved proof on /data directly.
    let challenge_resp = do_xhr_get(
        &format!("{}/api/paste/{}/challenge", BASE_URL, current_id),
        vec![("X-Account-Kid".to_string(), to_hex(&key.kid))],
        |_, _| {},
    )
    .await;
    let challenge: Option<RecipientAuthChallenge> = match challenge_resp {
        Ok(r) if (200..300).contains(&r.status) => r
            .body
            .as_ref()
            .and_then(|b| bitcode::decode::<RecipientAuthChallenge>(b).ok()),
        _ => None,
    };
    let challenge = match challenge {
        Some(c) => c,
        None => {
            popup_ctx.write().show_error(t!("recipient-auth-failed"));
            progress.set(None);
            return;
        }
    };

    let response_nonce = match solve_account_challenge(&key.scalar, &challenge.challenge) {
        Ok(nonce) => nonce,
        Err(e) => {
            popup_ctx
                .write()
                .show_error(t!("error-decryption-failed", error: e));
            progress.set(None);
            return;
        }
    };
    let proof = format!(
        "{}:{}",
        to_hex(&key.kid[..20]),
        general_purpose::STANDARD.encode(response_nonce)
    );

    progress.set(Some(ProgressState {
        status: t!("recipient-authenticating"),
        progress: 100.0,
    }));
    sleep_ms(0).await;

    progress.set(Some(ProgressState {
        status: t!("progress-downloading-content"),
        progress: 0.0,
    }));

    let content_result: Result<XhrResponse, String> =
        match fetch_stream(&data_url, &[("X-Account-Proof".to_string(), proof)]).await {
            Ok(fetch) if (200..300).contains(&fetch.status) => {
                let mut pending = Vec::new();
                match read_frame_from_stream(&fetch.reader, &mut pending).await {
                    Ok(frame_bytes) => {
                        if let Ok(
                            VersionedPasteFrame::V2 { header, .. }
                            | VersionedPasteFrame::Capsule { header, .. },
                        ) = split_versioned_paste_frame(&frame_bytes)
                        {
                            match open_v2_bundle(&header, None, Some(&key)) {
                                Ok((cek, manifest, manifest_hash)) => {
                                    handle_v2_bundle(
                                        current_id,
                                        header,
                                        fetch.reader,
                                        pending,
                                        cek,
                                        manifest,
                                        manifest_hash,
                                        BundleAuthState::Recipient(key),
                                        None,
                                        popup_ctx,
                                        try_count,
                                        ttl,
                                        progress,
                                        paste_content,
                                        burn_after_read,
                                        content_key,
                                        None,
                                        can_change_password,
                                        recipient_session,
                                    )
                                    .await;
                                }
                                Err(error) => {
                                    popup_ctx.write().show_error(t!(
                                        "error-decryption-failed",
                                        error: error
                                    ));
                                    progress.set(None);
                                }
                            }
                            return;
                        }
                        let mut body = frame_bytes;
                        body.extend_from_slice(&pending);
                        match read_all_remaining(&fetch.reader).await {
                            Ok(rest) => {
                                body.extend_from_slice(&rest);
                                Ok(XhrResponse {
                                    status: fetch.status,
                                    status_text: String::new(),
                                    body: Some(body),
                                })
                            }
                            Err(error) => Err(error),
                        }
                    }
                    Err(error) => Err(error),
                }
            }
            Ok(fetch) => {
                let body = read_all_remaining(&fetch.reader).await.ok();
                Ok(XhrResponse {
                    status: fetch.status,
                    status_text: String::new(),
                    body,
                })
            }
            Err(error) => Err(error),
        };

    match content_result {
        Ok(response) if response.status >= 200 && response.status < 300 => {
            let Some(body) = response.body else {
                popup_ctx.write().show_error(t!("error-empty-response"));
                progress.set(None);
                return;
            };
            let (frame_header, xchacha_nonce, kem, ciphertext, blake3_integrity) =
                match split_paste_frame_with_nonce(&body) {
                    Ok((header, nonce, kem, ciphertext, blake3_integrity)) => {
                        (header, nonce, kem, ciphertext, blake3_integrity)
                    }
                    Err(e) => {
                        popup_ctx
                            .write()
                            .show_error(t!("error-decryption-failed", error: e));
                        progress.set(None);
                        return;
                    }
                };
            if !blake3_integrity {
                popup_ctx.write().show_error(
                    "Security notice: this legacy paste predates authenticated file-completeness checks.",
                );
            }
            let Some(envelope) = frame_header.recipient.clone() else {
                popup_ctx
                    .write()
                    .show_error(t!("error-decryption-failed", error: "missing recipient envelope"));
                progress.set(None);
                return;
            };
            // ECDH symmetry: recipient (account scalar) and sender
            // (ephemeral scalar) both derive the same sealing key.
            let ecdh_peer = key
                .sender_recipient_pub
                .as_ref()
                .unwrap_or(&envelope.ephemeral_pub);
            let encryption_key_result = if let Some(kem_ciphertext) = kem {
                match key.xwing_shared_secret {
                    Some(shared_secret) => open_content_key_for_xwing_shared(
                        &shared_secret,
                        &envelope.nonce,
                        &envelope.sealed_cek,
                    ),
                    None if key.uses_xwing_account_key => open_content_key_for_xwing_account(
                        &key.scalar,
                        &kem_ciphertext,
                        &envelope.nonce,
                        &envelope.sealed_cek,
                    ),
                    None => open_content_key_for_legacy_xwing(
                        &key.scalar,
                        &kem_ciphertext,
                        &envelope.nonce,
                        &envelope.sealed_cek,
                    ),
                }
            } else {
                open_content_key_for_recipient(
                    &key.scalar,
                    ecdh_peer,
                    &envelope.nonce,
                    &envelope.sealed_cek,
                )
            };
            let encryption_key = match encryption_key_result {
                Ok(ck) => ck,
                Err(e) => {
                    popup_ctx
                        .write()
                        .show_error(t!("error-decryption-failed", error: e));
                    progress.set(None);
                    return;
                }
            };
            let content = match validate_integrity_frame(
                &frame_header,
                current_id,
                blake3_integrity,
                xchacha_nonce,
                &encryption_key,
                ciphertext,
            ) {
                Ok(result) => result,
                Err(e) => {
                    popup_ctx
                        .write()
                        .show_error(t!("error-decryption-failed", error: e));
                    progress.set(None);
                    return;
                }
            };
            let (content, expected_plaintext_hash) = content;
            content_key.set(Some(encryption_key));
            try_count.set(None);
            ttl.set(Some(frame_header.ttl));
            burn_after_read.set(frame_header.burn_after_read);
            recipient_session.set(Some(key));
            let paste_total_chunks = frame_header.total_chunks;
            let header_nonce = frame_header.nonce;
            let header_burn_after_read = frame_header.burn_after_read;

            let plaintext_size = match get_plaintext_size(paste_total_chunks, content.len()) {
                Ok(s) => s,
                Err(e) => {
                    popup_ctx
                        .write()
                        .show_error(t!("error-decryption-failed", error: e.to_string()));
                    progress.set(None);
                    return;
                }
            };

            let mut plaintext = Vec::with_capacity(plaintext_size);
            let mut plaintext_hasher = Blake3Hasher::new();
            progress.set(Some(ProgressState {
                status: format!(
                    "{} · 0.0 / {:.1} MiB",
                    t!("progress-decrypting-percent", percent: "0"),
                    plaintext_size as f64 / 1_048_576.0
                ),
                progress: 0.0,
            }));
            sleep_ms(0).await;
            let mut last_progress_update_ms = now_ms();
            let result: Result<(), String> = async {
                for i in 0..paste_total_chunks {
                    let (start, end) = get_chunk_bounds(paste_total_chunks, i, content.len());
                    let previous_len = plaintext.len();
                    match xchacha_nonce {
                        Some(nonce) => ContentCipherKind::XChaCha20Poly1305.decrypt_chunk(
                            &encryption_key,
                            &nonce,
                            i,
                            &content[start..end],
                            &mut plaintext,
                        )?,
                        None => ContentCipherKind::ChaCha20Poly1305.decrypt_chunk(
                            &encryption_key,
                            &header_nonce,
                            i,
                            &content[start..end],
                            &mut plaintext,
                        )?,
                    };
                    if expected_plaintext_hash.is_some() {
                        plaintext_hasher
                            .absorb(&plaintext[previous_len..])
                            .map_err(|e| format!("BLAKE3 hashing failed: {e}"))?;
                    }
                    let current_ms = now_ms();
                    if current_ms - last_progress_update_ms >= PROGRESS_DEBOUNCE_MS
                        || i + 1 == paste_total_chunks
                    {
                        last_progress_update_ms = current_ms;
                        let percent = ((i + 1) as f32 / paste_total_chunks as f32) * 100.0;
                        progress.set(Some(ProgressState {
                            status: format!(
                                "{} · {:.1} / {:.1} MiB",
                                t!("progress-decrypting-percent", percent: format!("{percent:.0}")),
                                plaintext.len() as f64 / 1_048_576.0,
                                plaintext_size as f64 / 1_048_576.0
                            ),
                            progress: percent,
                        }));
                        sleep_ms(0).await;
                    }
                }
                if let Some(expected) = expected_plaintext_hash {
                    let mut actual = [0u8; 32];
                    plaintext_hasher
                        .squeeze(&mut actual)
                        .map_err(|e| format!("BLAKE3 hashing failed: {e}"))?;
                    if actual != expected {
                        plaintext.zeroize();
                        return Err(
                            "Decrypted content does not match its BLAKE3 commitment".to_string()
                        );
                    }
                }
                Ok(())
            }
            .await;

            match result {
                Ok(()) => {
                    if header_burn_after_read {
                        let receipt = compute_burn_receipt(&encryption_key);
                        let burn_result = do_xhr_post(
                            &format!("{}/api/paste/{}/burn", BASE_URL, current_id),
                            receipt.to_vec(),
                            |_, _| {},
                        )
                        .await;
                        match burn_result {
                            Ok(r) if r.status >= 200 && r.status < 300 => {
                                popup_ctx.write().show_error(t!("burn-complete"));
                            }
                            Ok(r) if r.status == 410 => {}
                            _ => {}
                        }
                    }
                    can_change_password.set(false);
                    paste_content.set(Some(PasteContent {
                        bytes: plaintext,
                        data_type: frame_header.data_type,
                        filename: frame_header.filename,
                        content_type: frame_header.content_type,
                        allow_download: frame_header.allow_download,
                        bundle: None,
                        capsule: None,
                    }));
                    progress.set(None);
                }
                Err(e) => {
                    plaintext.zeroize();
                    popup_ctx
                        .write()
                        .show_error(t!("error-decryption-failed", error: e.to_string()));
                    progress.set(None);
                }
            }
        }
        Ok(response) => {
            popup_ctx
                .write()
                .show_error(t!("error-get-paste-failed", status: response.status.to_string()));
            progress.set(None);
        }
        Err(e) => {
            popup_ctx
                .write()
                .show_error(t!("error-send-request-failed", error: e));
            progress.set(None);
        }
    }
}

struct ChangePasswordParams {
    current_id: String,
    new_password: String,
    content_key: [u8; 32],
    old_hash: [u8; 32],
    popup_ctx: Signal<PopupContext>,
    busy: Signal<bool>,
    new_password_input: Signal<String>,
    confirm_password_input: Signal<String>,
}

async fn do_change_password(params: ChangePasswordParams) {
    let ChangePasswordParams {
        current_id,
        new_password,
        content_key,
        old_hash,
        mut popup_ctx,
        mut busy,
        mut new_password_input,
        mut confirm_password_input,
    } = params;
    busy.set(true);
    let result: Result<(), String> = async {
        // Re-wrap the same content key under the new password; the ciphertext
        // itself is never touched.
        let setup = encrypt_setup(&new_password, &content_key)?;
        let request = ChangePasswordRequest {
            salt: setup.salt,
            password_hash: setup.password_hash,
            key: KeyEnvelope {
                wrap_nonce: setup.wrap_nonce,
                wrapped_key: setup.wrapped_key,
            },
        };
        let encoded_hash = general_purpose::STANDARD.encode(old_hash);
        let response = do_xhr_post_headers(
            &format!("{}/api/paste/{}/password", BASE_URL, current_id),
            bitcode::encode(&request),
            vec![("X-Password-Hash".to_string(), encoded_hash)],
            |_, _| {},
        )
        .await;
        match response {
            Ok(r) if r.status >= 200 && r.status < 300 => Ok(()),
            Ok(r) if r.status == 401 => Err(t!("error-change-password-expired").to_string()),
            Ok(r) => {
                Err(t!("error-change-password-failed", status: r.status.to_string()).to_string())
            }
            Err(e) => Err(t!("error-change-password-failed", status: e).to_string()),
        }
    }
    .await;
    busy.set(false);
    match result {
        Ok(()) => {
            new_password_input.set(String::new());
            confirm_password_input.set(String::new());
            popup_ctx
                .write()
                .show_success(t!("change-password-success"));
        }
        Err(e) => popup_ctx.write().show_error(e),
    }
}

fn is_previewable(content_type: Option<&str>) -> bool {
    match content_type {
        Some(ct) => {
            ct.starts_with("image/")
                || ct.starts_with("text/")
                || ct == "application/json"
                || ct.starts_with("video/")
                || ct.starts_with("audio/")
                || ct == "application/pdf"
        }
        None => false,
    }
}

fn download_file(
    content: Vec<u8>,
    default_name: String,
    content_type: Option<String>,
) -> Result<(), String> {
    let uint8_array = js_sys::Uint8Array::from(content.as_slice());
    let props = BlobPropertyBag::new();
    if let Some(ct) = content_type {
        props.set_type(&ct);
    } else {
        props.set_type("application/octet-stream");
    }
    let blob = Blob::new_with_u8_array_sequence_and_options(
        &js_sys::Array::of1(&uint8_array.into()),
        &props,
    )
    .map_err(|e| format!("Failed to create blob: {:?}", e))?;

    let url = Url::create_object_url_with_blob(&blob)
        .map_err(|e| format!("Failed to create object URL: {:?}", e))?;

    let window = web_sys::window().ok_or("Failed to get browser window")?;
    let document = window.document().ok_or("Failed to get document")?;
    let a = document
        .create_element("a")
        .map_err(|e| format!("Failed to create anchor element: {:?}", e))?
        .dyn_into::<HtmlAnchorElement>()
        .map_err(|_| "Failed to convert to anchor element")?;

    a.set_href(&url);
    a.set_download(&default_name);
    a.click();

    Url::revoke_object_url(&url).map_err(|e| format!("Failed to revoke object URL: {:?}", e))?;

    Ok(())
}
