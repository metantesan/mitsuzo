use crate::BASE_URL;
use crate::Route;
use crate::account::{
    RecipientEphemeral, RecipientTarget, fetch_xwing_public_key, use_recipient_ephemerals,
    use_recipient_target,
};
use crate::bundle_web::{
    BundleInput, WebFile, build_compressed_block, prepare_bundle_with_progress,
};
use crate::components::{PopupContext, QrCode};
use crate::sanitize_id;
use crate::utils::{
    copy_to_clipboard, do_xhr_get, do_xhr_post, do_xhr_post_headers, do_xhr_put_headers, sleep_ms,
};
use base64::Engine as _;
use dioxus::html::HasFileData;
use dioxus::prelude::*;
use dioxus_i18n::t;
use mitsuzo_bundle::{BundleKind, BundlePlan};
use mitsuzo_core::{
    ContentCipherKind, ContentStreamEncoder, V2CommitmentContext, account_id_matches_query,
    blake3_digest, compute_burn_receipt, encrypt_metadata, encrypt_setup, encrypt_v2_commitment,
    generate_content_key, get_ciphertext_size, seal_content_key_for_xwing,
};
use mitsuzo_types::{
    AccountProfileResponse, CHUNK_SIZE, ChunkInfoResponse, CipherSuite, CreatePasteMultiRequest,
    CreatePasteV2Request, GetStatsResponse, InitPasteResponse, KeyEnvelope, MAX_PASTE_SIZE,
    MultiRecipientEnvelope, PROTOCOL_VERSION_ENCRYPTED_BUNDLE, RecipientEnvelope,
    UPLOAD_CHUNK_SIZE, encode_multi_recipient_create, encode_v2_create,
    v2_commitment_ciphertext_len,
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use wasm_bindgen::{JsCast, JsValue};
use web_sys;

const UPLOAD_RETRY_MAX_DELAY_MS: u32 = 10_000;

async fn upload_chunk_with_retry<F>(
    url: &str,
    body: Vec<u8>,
    upload_token: &str,
    cancel_flag: Arc<AtomicBool>,
    mut on_progress: F,
) -> Result<(), String>
where
    F: FnMut(u64, u64),
{
    let mut retry_count = 0u32;
    loop {
        if cancel_flag.load(Ordering::Relaxed) {
            return Err("upload cancelled".to_string());
        }
        let result = do_xhr_put_headers(
            url,
            body.clone(),
            vec![("X-Upload-Token".to_string(), upload_token.to_string())],
            cancel_flag.clone(),
            &mut on_progress,
        )
        .await;
        match result {
            Ok(response) if (200..300).contains(&response.status) => return Ok(()),
            Ok(response)
                if response.status == 408
                    || response.status == 425
                    || response.status == 429
                    || (500..600).contains(&response.status) =>
            {
                retry_count = retry_count.saturating_add(1);
            }
            Ok(response) => return Err(format!("upload rejected: HTTP {}", response.status)),
            Err(error) if cancel_flag.load(Ordering::Relaxed) => return Err(error),
            Err(_) => retry_count = retry_count.saturating_add(1),
        }
        let exponent = retry_count.saturating_sub(1).min(5);
        let delay_ms = 400u32
            .saturating_mul(1u32 << exponent)
            .min(UPLOAD_RETRY_MAX_DELAY_MS);
        sleep_ms(delay_ms).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn upload_ciphertext_chunk(
    paste_id: &str,
    upload_token: &str,
    batch: Vec<u8>,
    uploaded_chunks: u32,
    uploaded_ciphertext: u64,
    ciphertext_size: u64,
    expected_upload_chunks: u64,
    encrypted_fraction: f32,
    cancel_flag: Arc<AtomicBool>,
    mut progress: Signal<Option<ProgressState>>,
) -> Result<(), String> {
    let batch_len = batch.len() as u64;
    let chunk_number = uploaded_chunks.saturating_add(1);
    let total_chunks = expected_upload_chunks.max(1);
    let encrypted_fraction = encrypted_fraction.clamp(0.0, 1.0);
    let base = uploaded_ciphertext;
    let overall = |completed: u64| -> f32 {
        (20.0
            + 35.0 * encrypted_fraction
            + 40.0 * (completed as f32 / ciphertext_size.max(1) as f32))
            .clamp(0.0, 95.0)
    };
    progress.set(Some(ProgressState {
        status: format!(
            "Uploading chunk {}/{} · 0 B / {} · total {} / {}",
            chunk_number,
            total_chunks,
            format_size(batch_len),
            format_size(base),
            format_size(ciphertext_size)
        ),
        progress: overall(base),
    }));
    sleep_ms(0).await;
    let url = format!(
        "{}/api/paste/{}/chunk/{}",
        BASE_URL, paste_id, uploaded_chunks
    );
    let mut upload_progress = progress;
    upload_chunk_with_retry(
        &url,
        batch,
        upload_token,
        cancel_flag,
        move |loaded, total| {
            let fraction = if total > 0 {
                (loaded as f64 / total as f64).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let chunk_loaded = ((batch_len as f64) * fraction) as u64;
            let completed = base.saturating_add(chunk_loaded);
            let percent = (20.0
                + 35.0 * encrypted_fraction
                + 40.0 * (completed as f32 / ciphertext_size.max(1) as f32))
                .clamp(0.0, 95.0);
            upload_progress.set(Some(ProgressState {
                status: format!(
                    "Uploading chunk {}/{} · {} / {} · total {} / {}",
                    chunk_number,
                    total_chunks,
                    format_size(chunk_loaded.min(batch_len)),
                    format_size(batch_len),
                    format_size(completed.min(ciphertext_size)),
                    format_size(ciphertext_size)
                ),
                progress: percent,
            }));
        },
    )
    .await?;
    let completed = base.saturating_add(batch_len);
    progress.set(Some(ProgressState {
        status: format!(
            "Uploaded chunk {}/{} · {} / {}",
            chunk_number,
            total_chunks,
            format_size(completed),
            format_size(ciphertext_size)
        ),
        progress: overall(completed),
    }));
    sleep_ms(0).await;
    Ok(())
}

/// Sender-held recipient key material kept for the session so the creator can
/// reopen their own recipient-mode paste.
struct SenderEphemeralKey {
    recipient_kid: [u8; 32],
    recipient_pub: [u8; 32],
    ephemeral_priv: [u8; 32],
    xwing_shared_secret: Option<[u8; 32]>,
}

fn format_count(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{:.1}M", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{:.1}K", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

fn format_size(bytes: u64) -> String {
    const MB: u64 = 1024 * 1024;
    const GB: u64 = 1024 * MB;
    if bytes >= GB {
        format!("{:.1} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.1} MB", bytes as f64 / MB as f64)
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{} bytes", bytes)
    }
}

async fn cancel_remote_paste(id: &str, upload_token: &str) {
    let _ = do_xhr_post_headers(
        &format!("{}/api/paste/{id}/cancel", BASE_URL),
        Vec::new(),
        vec![("X-Upload-Token".to_string(), upload_token.to_string())],
        |_, _| {},
    )
    .await;
}

fn request_create_cancel(
    mut progress: Signal<Option<ProgressState>>,
    create_cancel: Signal<Option<Arc<AtomicBool>>>,
) -> bool {
    let Some(cancel_flag) = create_cancel.read().as_ref().cloned() else {
        return false;
    };
    cancel_flag.store(true, Ordering::Relaxed);
    let current_progress = progress
        .read()
        .as_ref()
        .map(|state| state.progress)
        .unwrap_or(0.0);
    progress.set(Some(ProgressState {
        status: t!("progress-cancelling"),
        progress: current_progress,
    }));
    true
}

fn format_duration(seconds: u32) -> String {
    if seconds >= 60 && seconds.is_multiple_of(60) {
        let mins = seconds / 60;
        if mins == 1 {
            "1 minute".to_string()
        } else {
            format!("{} minutes", mins)
        }
    } else {
        format!("{} seconds", seconds)
    }
}

#[derive(Clone, Debug)]
pub struct ProgressState {
    pub status: String,
    pub progress: f32,
}

#[derive(Clone, Copy, PartialEq)]
enum EncryptMode {
    Password,
    Account,
}

#[component]
pub fn home_view() -> Element {
    let mut content = use_signal(String::new);
    let mut password_input = use_signal(String::new);
    let mut include_password_in_url = use_signal(|| false);
    let mut try_count_preset = use_signal(|| "5".to_string());
    let mut try_count_custom = use_signal(|| "5".to_string());
    let mut generated_id: Signal<Option<String>> = use_signal(|| None);
    let mut bin_id_input = use_signal(String::new);
    let navigator = use_navigator();
    let mut selected_files: Signal<Vec<WebFile>> = use_signal(Vec::new);
    let mut progress: Signal<Option<ProgressState>> = use_signal(|| None);
    let create_cancel: Signal<Option<Arc<AtomicBool>>> = use_signal(|| None);
    let mut popup_ctx = use_context::<Signal<PopupContext>>();
    let stats = use_context::<Signal<Option<GetStatsResponse>>>();
    let auto_generated = use_signal(|| false);
    let mut disable_download = use_signal(|| false);
    let mut burn_after_read = use_signal(|| false);
    let mut drag_over = use_signal(|| false);
    let mut ttl_preset = use_signal(|| "43200".to_string());
    let mut ttl_custom = use_signal(|| "43200".to_string());
    let recipient = use_recipient_target();
    let recipient_ephemerals = use_recipient_ephemerals();
    let mut selected_recipients = use_signal(move || {
        recipient
            .read()
            .clone()
            .into_iter()
            .collect::<Vec<RecipientTarget>>()
    });
    let mut recipient_search = use_signal(String::new);
    let mut use_xchacha = use_signal(|| true);
    let mut cipher_menu_open = use_signal(|| false);
    let mut encrypt_mode = use_signal(move || {
        if recipient.read().is_some() {
            EncryptMode::Account
        } else {
            EncryptMode::Password
        }
    });

    let search_recipient = {
        let mut recipient_search = recipient_search;
        let mut selected_recipients = selected_recipients;
        let mut popup_ctx = popup_ctx;
        move |_| {
            let query = recipient_search.read().trim().to_string();
            if query.is_empty() {
                popup_ctx.write().show_error(t!("user-not-found"));
                return;
            }
            spawn(async move {
                let url = format!("{}/api/account/{}", BASE_URL, query);
                match do_xhr_get(&url, vec![], |_, _| {}).await {
                    Ok(r) if r.status >= 200 && r.status < 300 => {
                        if let Some(body) = r.body
                            && let Ok(p) = bitcode::decode::<AccountProfileResponse>(&body)
                        {
                            if !account_id_matches_query(&query, &p.kid) {
                                popup_ctx.write().show_error(t!("user-not-found"));
                                return;
                            }
                            match fetch_xwing_public_key(&p.kid).await {
                                Ok(xwing_pubkey) => {
                                    let target = RecipientTarget {
                                        kid: p.kid,
                                        kid_prefix: p.kid_prefix,
                                        pubkey: p.pubkey,
                                        xwing_pubkey,
                                        name: p.name.clone(),
                                    };
                                    let mut list = selected_recipients.read().clone();
                                    if list.iter().any(|item| item.kid == target.kid) {
                                        popup_ctx
                                            .write()
                                            .show_error(t!("recipient-already-selected"));
                                    } else {
                                        list.push(target);
                                        selected_recipients.set(list);
                                        recipient_search.set(String::new());
                                        popup_ctx
                                            .write()
                                            .show_success(t!("recipient-found", name: p.name));
                                    }
                                }
                                Err(e) => popup_ctx.write().show_error(e),
                            }
                        } else {
                            popup_ctx.write().show_error(t!("user-not-found"));
                        }
                    }
                    _ => popup_ctx.write().show_error(t!("user-not-found")),
                }
            });
        }
    };

    let mut ttl_initialized = use_signal(|| false);
    use_effect({
        let mut ttl_preset = ttl_preset;
        let mut ttl_custom = ttl_custom;
        move || {
            if *ttl_initialized.read() {
                return;
            }
            let stats_guard = stats.read();
            let Some(s) = stats_guard.as_ref() else {
                return;
            };
            ttl_initialized.set(true);
            if s.max_ttl_seconds >= 43200 {
                return;
            }
            let default = s.max_ttl_seconds.min(43200).to_string();
            if ttl_preset.read().as_str() == "43200" {
                ttl_preset.set(default.clone());
            }
            if ttl_custom.read().as_str() == "43200" {
                ttl_custom.set(default);
            }
        }
    });

    let ttl_presets: Vec<(u32, String)> = {
        let max_ttl = stats
            .read()
            .as_ref()
            .map(|s| s.max_ttl_seconds)
            .unwrap_or(43200);
        let mut presets: Vec<(u32, String)> = Vec::new();
        if max_ttl >= 60 {
            presets.push((60, t!("ttl-1min")));
        }
        if max_ttl >= 300 {
            presets.push((300, t!("ttl-5min")));
        }
        if max_ttl >= 1800 {
            presets.push((1800, t!("ttl-30min")));
        }
        if max_ttl >= 3600 {
            presets.push((3600, t!("ttl-1hour")));
        }
        if max_ttl >= 21600 {
            presets.push((21600, t!("ttl-6hour")));
        }
        if max_ttl >= 43200 {
            presets.push((43200, t!("ttl-12hour")));
        }
        if presets.is_empty() {
            presets.push((max_ttl.max(1), t!("ttl-1min")));
        }
        presets
    };

    let demo_mode = stats.read().as_ref().map(|s| s.demo_mode).unwrap_or(false);
    let demo_ttl_text = format_duration(
        stats
            .read()
            .as_ref()
            .map(|s| s.max_ttl_seconds)
            .unwrap_or(43200),
    );
    let demo_size_text = format_size(
        stats
            .read()
            .as_ref()
            .map(|s| s.max_file_size)
            .unwrap_or(MAX_PASTE_SIZE as u64),
    );

    let create_paste = {
        let mut auto_generated = auto_generated;
        let mut burn_after_read = burn_after_read;
        let disable_download = disable_download;
        let mut recipient_ephemerals = recipient_ephemerals;
        let mut create_cancel = create_cancel;
        move |_| {
            spawn(async move {
                let mode = *encrypt_mode.read();
                let recipient_targets = selected_recipients.read().clone();
                let password = password_input.read().clone();
                let password_mode = mode == EncryptMode::Password;
                let auto_password = password_mode && password.is_empty();
                auto_generated.set(auto_password);
                if auto_password {
                    burn_after_read.set(true);
                }
                let burn_after = *burn_after_read.read() || auto_password;
                let password = if auto_password {
                    let mut buf = [0u8; 16];
                    if let Err(e) = getrandom::fill(&mut buf) {
                        popup_ctx.write().show_error(t!(
                            "error-encryption-failed",
                            error: format!("random password generation failed: {e}")
                        ));
                        return;
                    }
                    let auto_pw = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf);
                    password_input.set(auto_pw.clone());
                    auto_pw
                } else {
                    password
                };
                if !password_mode && recipient_targets.is_empty() {
                    popup_ctx.write().show_error(t!("recipient-required"));
                    return;
                }
                let cancel_flag = Arc::new(AtomicBool::new(false));
                create_cancel.set(Some(cancel_flag.clone()));
                progress.set(Some(ProgressState {
                    status: t!("progress-validating"),
                    progress: 0.0,
                }));
                let try_count_value = if try_count_preset.read().as_str() == "custom" {
                    try_count_custom.read().clone()
                } else {
                    try_count_preset.read().clone()
                };
                let try_count = try_count_value.parse::<u32>().ok();
                let ttl_value = if ttl_preset.read().as_str() == "custom" {
                    ttl_custom.read().clone()
                } else {
                    ttl_preset.read().clone()
                };
                let max_ttl = stats
                    .read()
                    .as_ref()
                    .map(|s| s.max_ttl_seconds)
                    .unwrap_or(43200);
                let mut ttl_seconds_option = ttl_value.parse::<u32>().ok();
                if let Some(ref mut ts) = ttl_seconds_option {
                    if *ts > max_ttl {
                        *ts = max_ttl;
                    }
                } else {
                    popup_ctx.write().show_error(t!("error-ttl-invalid"));
                    create_cancel.set(None);
                    progress.set(None);
                    return;
                }
                let max_size = stats
                    .read()
                    .as_ref()
                    .map(|s| s.max_file_size)
                    .unwrap_or(MAX_PASTE_SIZE as u64);

                let files = selected_files.read().clone();
                let (kind, inputs, is_text): (BundleKind, Vec<BundleInput>, bool) =
                    if files.is_empty() {
                        let text_content = content.read().clone();
                        if text_content.is_empty() {
                            popup_ctx.write().show_error(t!("error-content-empty"));
                            create_cancel.set(None);
                            progress.set(None);
                            return;
                        }
                        if text_content.len() as u64 > max_size {
                            popup_ctx.write().show_error(t!(
                                "error-file-too-large",
                                size: format_size(max_size)
                            ));
                            create_cancel.set(None);
                            progress.set(None);
                            return;
                        }
                        (
                            BundleKind::Text,
                            vec![BundleInput::Memory {
                                path: "paste.txt".to_string(),
                                content_type: "text/plain; charset=utf-8".to_string(),
                                bytes: text_content.into_bytes(),
                            }],
                            true,
                        )
                    } else {
                        let total: u64 = files
                            .iter()
                            .try_fold(0u64, |sum, file| sum.checked_add(file.size))
                            .unwrap_or(u64::MAX);
                        if total > max_size {
                            popup_ctx.write().show_error(t!(
                                "error-file-too-large",
                                size: format_size(max_size)
                            ));
                            create_cancel.set(None);
                            progress.set(None);
                            return;
                        }
                        (
                            BundleKind::Files,
                            files.into_iter().map(BundleInput::File).collect::<Vec<_>>(),
                            false,
                        )
                    };
                let plan = match BundlePlan::plan(
                    kind,
                    inputs.iter().map(BundleInput::descriptor).collect(),
                    Vec::new(),
                ) {
                    Ok(plan) => plan,
                    Err(error) => {
                        popup_ctx
                            .write()
                            .show_error(t!("error-encryption-failed", error: error.to_string()));
                        create_cancel.set(None);
                        progress.set(None);
                        return;
                    }
                };

                progress.set(Some(ProgressState {
                    status: if is_text {
                        t!("progress-processing-text")
                    } else {
                        t!("progress-processing-file")
                    },
                    progress: 2.0,
                }));
                let prepared = match prepare_bundle_with_progress(&plan, &inputs, |done, total| {
                    let total = total.max(1);
                    let percent = 2.0 + 18.0 * done as f32 / total as f32;
                    progress.set(Some(ProgressState {
                        status: format!("Processing and compressing · {done}/{total} blocks"),
                        progress: percent,
                    }));
                })
                .await
                {
                    Ok(value) => value,
                    Err(error) => {
                        popup_ctx
                            .write()
                            .show_error(t!("error-encryption-failed", error: error));
                        create_cancel.set(None);
                        progress.set(None);
                        return;
                    }
                };
                if cancel_flag.load(Ordering::Relaxed) {
                    create_cancel.set(None);
                    progress.set(None);
                    return;
                }
                let content_key = match generate_content_key() {
                    Ok(key) => key,
                    Err(error) => {
                        popup_ctx
                            .write()
                            .show_error(t!("error-encryption-failed", error: error));
                        create_cancel.set(None);
                        progress.set(None);
                        return;
                    }
                };
                let use_xchacha = *use_xchacha.read();
                let cipher_suite = if use_xchacha {
                    CipherSuite::XChaCha20Poly1305
                } else {
                    CipherSuite::ChaCha20Poly1305
                };
                let cipher_kind = if use_xchacha {
                    ContentCipherKind::XChaCha20Poly1305
                } else {
                    ContentCipherKind::ChaCha20Poly1305
                };
                let mut nonce = vec![0u8; cipher_suite.nonce_len()];
                if let Err(e) = getrandom::fill(&mut nonce) {
                    popup_ctx.write().show_error(t!(
                        "error-encryption-failed",
                        error: format!("nonce generation failed: {e}")
                    ));
                    create_cancel.set(None);
                    progress.set(None);
                    return;
                }
                let mut session_ephemeral: Option<SenderEphemeralKey> = None;
                let mut multi_recipients: Vec<MultiRecipientEnvelope> = Vec::new();
                let (
                    salt,
                    password_hash,
                    key_envelope,
                    recipient_envelope,
                    recipient_pub,
                    xwing_ciphertext,
                ) = if !password_mode {
                    if recipient_targets.len() == 1 {
                        let target = &recipient_targets[0];
                        let (shared_secret, kem_ciphertext, env_nonce, sealed_cek) =
                            match seal_content_key_for_xwing(&target.xwing_pubkey, &content_key) {
                                Ok(result) => result,
                                Err(e) => {
                                    popup_ctx.write().show_error(t!(
                                        "error-encryption-failed",
                                        error: e.to_string()
                                    ));
                                    create_cancel.set(None);
                                    progress.set(None);
                                    return;
                                }
                            };
                        session_ephemeral = Some(SenderEphemeralKey {
                            recipient_kid: target.kid,
                            recipient_pub: target.pubkey,
                            ephemeral_priv: [0; 32],
                            xwing_shared_secret: Some(shared_secret),
                        });
                        (
                            None,
                            None,
                            None,
                            Some(RecipientEnvelope {
                                recipient_kid: target.kid,
                                ephemeral_pub: [0; 32],
                                nonce: env_nonce,
                                sealed_cek,
                            }),
                            Some(target.pubkey),
                            Some(kem_ciphertext),
                        )
                    } else {
                        for target in &recipient_targets {
                            let (_shared_secret, kem_ciphertext, env_nonce, sealed_cek) =
                                match seal_content_key_for_xwing(&target.xwing_pubkey, &content_key)
                                {
                                    Ok(result) => result,
                                    Err(e) => {
                                        popup_ctx.write().show_error(t!(
                                            "error-encryption-failed",
                                            error: e.to_string()
                                        ));
                                        create_cancel.set(None);
                                        progress.set(None);
                                        return;
                                    }
                                };
                            multi_recipients.push(MultiRecipientEnvelope {
                                recipient: RecipientEnvelope {
                                    recipient_kid: target.kid,
                                    ephemeral_pub: [0; 32],
                                    nonce: env_nonce,
                                    sealed_cek,
                                },
                                recipient_pub: target.pubkey,
                                xwing_ciphertext: kem_ciphertext,
                            });
                        }
                        (None, None, None, None, None, None)
                    }
                } else {
                    let setup = match encrypt_setup(&password, &content_key) {
                        Ok(data) => data,
                        Err(e) => {
                            popup_ctx.write().show_error(t!(
                                "error-encryption-failed",
                                error: e.to_string()
                            ));
                            create_cancel.set(None);
                            progress.set(None);
                            return;
                        }
                    };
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
                    match encrypt_metadata(&content_key, &prepared.encoded_manifest) {
                        Ok(value) => value,
                        Err(e) => {
                            popup_ctx
                                .write()
                                .show_error(t!("error-encryption-failed", error: e));
                            create_cancel.set(None);
                            progress.set(None);
                            return;
                        }
                    };
                let total_chunks = if prepared.manifest.archive_size == 0 {
                    1
                } else {
                    match u32::try_from(prepared.manifest.archive_size.div_ceil(CHUNK_SIZE as u64))
                    {
                        Ok(chunks) => chunks,
                        Err(_) => {
                            popup_ctx.write().show_error(t!(
                                "error-file-too-large",
                                size: format_size(max_size)
                            ));
                            create_cancel.set(None);
                            progress.set(None);
                            return;
                        }
                    }
                };
                let archive_size_usize = match usize::try_from(prepared.manifest.archive_size) {
                    Ok(size) => size,
                    Err(_) => {
                        popup_ctx.write().show_error(t!(
                            "error-file-too-large",
                            size: format_size(max_size)
                        ));
                        create_cancel.set(None);
                        progress.set(None);
                        return;
                    }
                };
                let commitment_len = v2_commitment_ciphertext_len(6) as u64;
                let ciphertext_size = match (get_ciphertext_size(archive_size_usize) as u64)
                    .checked_add(commitment_len)
                {
                    Some(size) => size,
                    None => {
                        popup_ctx.write().show_error(t!(
                            "error-encryption-failed",
                            error: "ciphertext size overflow"
                        ));
                        create_cancel.set(None);
                        progress.set(None);
                        return;
                    }
                };
                let burn_receipt_hash = if burn_after {
                    compute_burn_receipt(&content_key)
                } else {
                    [0u8; 32]
                };
                let header_bytes = if !multi_recipients.is_empty() {
                    let request = CreatePasteMultiRequest {
                        protocol_version: PROTOCOL_VERSION_ENCRYPTED_BUNDLE,
                        cipher: cipher_suite,
                        nonce: nonce.clone(),
                        ttl_seconds: ttl_seconds_option,
                        allow_download: !*disable_download.read(),
                        burn_after_read: burn_after,
                        burn_receipt_hash,
                        total_chunks,
                        ciphertext_size,
                        encrypted_metadata,
                        recipients: multi_recipients,
                    };
                    encode_multi_recipient_create(&request)
                } else {
                    let request = CreatePasteV2Request {
                        protocol_version: PROTOCOL_VERSION_ENCRYPTED_BUNDLE,
                        cipher: cipher_suite,
                        nonce: nonce.clone(),
                        salt,
                        password_hash,
                        key: key_envelope,
                        try_count: if recipient_envelope.is_some() {
                            None
                        } else {
                            try_count
                        },
                        ttl_seconds: ttl_seconds_option,
                        allow_download: !*disable_download.read(),
                        burn_after_read: burn_after,
                        burn_receipt_hash,
                        recipient: recipient_envelope,
                        recipient_pub,
                        xwing_ciphertext,
                        total_chunks,
                        ciphertext_size,
                        encrypted_metadata,
                    };
                    encode_v2_create(&request)
                };
                progress.set(Some(ProgressState {
                    status: t!("progress-initiating-upload"),
                    progress: 20.0,
                }));
                let init_result =
                    do_xhr_post(&format!("{}/api/paste", BASE_URL), header_bytes, |_, _| {}).await;
                let (paste_id, upload_token) = match init_result {
                    Ok(response) if response.status >= 200 && response.status < 300 => {
                        match response
                            .body
                            .and_then(|body| bitcode::decode::<InitPasteResponse>(&body).ok())
                        {
                            Some(init) => (
                                init.id,
                                base64::engine::general_purpose::STANDARD.encode(init.upload_token),
                            ),
                            None => {
                                popup_ctx.write().show_error(t!(
                                    "error-parse-response-failed",
                                    error: "init response"
                                ));
                                create_cancel.set(None);
                                progress.set(None);
                                return;
                            }
                        }
                    }
                    _ => {
                        popup_ctx.write().show_error(t!(
                            "error-create-paste-failed",
                            status: "init"
                        ));
                        create_cancel.set(None);
                        progress.set(None);
                        return;
                    }
                };
                if cancel_flag.load(Ordering::Relaxed) {
                    cancel_remote_paste(&paste_id, &upload_token).await;
                    create_cancel.set(None);
                    progress.set(None);
                    return;
                }
                let mut encoder = match ContentStreamEncoder::new(cipher_kind, &content_key, &nonce)
                {
                    Ok(value) => value,
                    Err(e) => {
                        cancel_remote_paste(&paste_id, &upload_token).await;
                        popup_ctx
                            .write()
                            .show_error(t!("error-encryption-failed", error: e));
                        create_cancel.set(None);
                        progress.set(None);
                        return;
                    }
                };
                let mut pending: Vec<u8> = Vec::with_capacity(UPLOAD_CHUNK_SIZE + CHUNK_SIZE + 64);
                let mut uploaded_chunks = 0u32;
                let mut uploaded_ciphertext = 0u64;
                let expected_upload_chunks = ciphertext_size.div_ceil(UPLOAD_CHUNK_SIZE as u64);
                let total_blocks = plan.blocks.len().max(1);
                let total_archive_bytes = prepared.manifest.archive_size;
                let mut encrypted_input_bytes = 0u64;
                progress.set(Some(ProgressState {
                    status: t!("progress-encrypting"),
                    progress: 20.0,
                }));
                for (block_index, block) in plan.blocks.iter().enumerate() {
                    if cancel_flag.load(Ordering::Relaxed) {
                        cancel_remote_paste(&paste_id, &upload_token).await;
                        create_cancel.set(None);
                        progress.set(None);
                        return;
                    }
                    let encrypted_fraction = if total_archive_bytes == 0 {
                        0.0
                    } else {
                        (encrypted_input_bytes as f32 / total_archive_bytes as f32).clamp(0.0, 1.0)
                    };
                    let uploaded_fraction = (uploaded_ciphertext as f32
                        / ciphertext_size.max(1) as f32)
                        .clamp(0.0, 1.0);
                    progress.set(Some(ProgressState {
                        status: format!(
                            "Compressing block {}/{} · {} / {} encrypted",
                            block_index + 1,
                            total_blocks,
                            format_size(encrypted_input_bytes.min(total_archive_bytes)),
                            format_size(total_archive_bytes)
                        ),
                        progress: 20.0 + 35.0 * encrypted_fraction + 40.0 * uploaded_fraction,
                    }));
                    sleep_ms(0).await;
                    let compressed = match build_compressed_block(block, &inputs).await {
                        Ok(value) => value,
                        Err(e) => {
                            cancel_remote_paste(&paste_id, &upload_token).await;
                            popup_ctx
                                .write()
                                .show_error(t!("error-encryption-failed", error: e));
                            create_cancel.set(None);
                            progress.set(None);
                            return;
                        }
                    };
                    if compressed.len() != prepared.compressed_sizes[block_index] as usize {
                        cancel_remote_paste(&paste_id, &upload_token).await;
                        popup_ctx.write().show_error(t!(
                            "error-encryption-failed",
                            error: "compression output changed between passes"
                        ));
                        create_cancel.set(None);
                        progress.set(None);
                        return;
                    }
                    let mut offset = 0usize;
                    while offset < compressed.len() {
                        if cancel_flag.load(Ordering::Relaxed) {
                            cancel_remote_paste(&paste_id, &upload_token).await;
                            create_cancel.set(None);
                            progress.set(None);
                            return;
                        }
                        let end = (offset + CHUNK_SIZE).min(compressed.len());
                        let slice = &compressed[offset..end];
                        if let Err(e) = encoder.push(slice, &mut pending) {
                            cancel_remote_paste(&paste_id, &upload_token).await;
                            popup_ctx
                                .write()
                                .show_error(t!("error-encryption-failed", error: e));
                            create_cancel.set(None);
                            progress.set(None);
                            return;
                        }
                        encrypted_input_bytes = encrypted_input_bytes
                            .saturating_add((end - offset) as u64)
                            .min(total_archive_bytes);
                        offset = end;
                        let encrypted_fraction = if total_archive_bytes == 0 {
                            0.0
                        } else {
                            (encrypted_input_bytes as f32 / total_archive_bytes as f32)
                                .clamp(0.0, 1.0)
                        };
                        let uploaded_fraction = (uploaded_ciphertext as f32
                            / ciphertext_size.max(1) as f32)
                            .clamp(0.0, 1.0);
                        let encrypted_chunks = encoder.chunks_written();
                        progress.set(Some(ProgressState {
                            status: format!(
                                "Encrypting chunk {}/{} · {} / {}",
                                encrypted_chunks.min(total_chunks),
                                total_chunks,
                                format_size(encrypted_input_bytes.min(total_archive_bytes)),
                                format_size(total_archive_bytes)
                            ),
                            progress: 20.0 + 35.0 * encrypted_fraction + 40.0 * uploaded_fraction,
                        }));
                        if encrypted_chunks.is_multiple_of(4) || end >= compressed.len() {
                            sleep_ms(0).await;
                        }
                        while pending.len() >= UPLOAD_CHUNK_SIZE {
                            let rest = pending.split_off(UPLOAD_CHUNK_SIZE);
                            let batch = std::mem::replace(&mut pending, rest);
                            let batch_len = batch.len() as u64;
                            if let Err(e) = upload_ciphertext_chunk(
                                &paste_id,
                                &upload_token,
                                batch,
                                uploaded_chunks,
                                uploaded_ciphertext,
                                ciphertext_size,
                                expected_upload_chunks,
                                encrypted_fraction,
                                cancel_flag.clone(),
                                progress,
                            )
                            .await
                            {
                                cancel_remote_paste(&paste_id, &upload_token).await;
                                popup_ctx.write().show_error(t!(
                                    "error-create-paste-failed",
                                    status: e
                                ));
                                create_cancel.set(None);
                                progress.set(None);
                                return;
                            }
                            uploaded_ciphertext += batch_len;
                            uploaded_chunks += 1;
                        }
                    }
                }
                let data_chunks = match encoder.finish(&mut pending) {
                    Ok(chunks) => chunks,
                    Err(e) => {
                        cancel_remote_paste(&paste_id, &upload_token).await;
                        popup_ctx
                            .write()
                            .show_error(t!("error-encryption-failed", error: e));
                        create_cancel.set(None);
                        progress.set(None);
                        return;
                    }
                };
                if data_chunks != total_chunks {
                    cancel_remote_paste(&paste_id, &upload_token).await;
                    popup_ctx.write().show_error(t!(
                        "error-encryption-failed",
                        error: "content chunk count mismatch"
                    ));
                    create_cancel.set(None);
                    progress.set(None);
                    return;
                }
                let uploaded_fraction =
                    (uploaded_ciphertext as f32 / ciphertext_size.max(1) as f32).clamp(0.0, 1.0);
                progress.set(Some(ProgressState {
                    status: format!(
                        "Encrypted {}/{} chunks · sealing final commitment",
                        data_chunks, total_chunks
                    ),
                    progress: 20.0 + 35.0 + 40.0 * uploaded_fraction,
                }));
                sleep_ms(0).await;
                let manifest_hash = match blake3_digest(&prepared.encoded_manifest) {
                    Ok(hash) => hash,
                    Err(e) => {
                        cancel_remote_paste(&paste_id, &upload_token).await;
                        popup_ctx
                            .write()
                            .show_error(t!("error-encryption-failed", error: e));
                        create_cancel.set(None);
                        progress.set(None);
                        return;
                    }
                };
                if let Err(e) = encrypt_v2_commitment(
                    cipher_kind,
                    &content_key,
                    &nonce,
                    V2CommitmentContext {
                        paste_id: &paste_id,
                        total_chunks,
                        archive_len: prepared.manifest.archive_size,
                        manifest_hash: &manifest_hash,
                    },
                    &prepared.archive_hash,
                    &mut pending,
                ) {
                    cancel_remote_paste(&paste_id, &upload_token).await;
                    popup_ctx
                        .write()
                        .show_error(t!("error-encryption-failed", error: e));
                    create_cancel.set(None);
                    progress.set(None);
                    return;
                }
                if !pending.is_empty() {
                    let batch_len = pending.len() as u64;
                    if let Err(e) = upload_ciphertext_chunk(
                        &paste_id,
                        &upload_token,
                        std::mem::take(&mut pending),
                        uploaded_chunks,
                        uploaded_ciphertext,
                        ciphertext_size,
                        expected_upload_chunks,
                        1.0,
                        cancel_flag.clone(),
                        progress,
                    )
                    .await
                    {
                        cancel_remote_paste(&paste_id, &upload_token).await;
                        popup_ctx.write().show_error(t!(
                            "error-create-paste-failed",
                            status: e
                        ));
                        create_cancel.set(None);
                        progress.set(None);
                        return;
                    }
                    uploaded_ciphertext += batch_len;
                    uploaded_chunks += 1;
                }
                if uploaded_ciphertext != ciphertext_size
                    || u64::from(uploaded_chunks) != expected_upload_chunks
                {
                    cancel_remote_paste(&paste_id, &upload_token).await;
                    popup_ctx.write().show_error(t!(
                        "error-upload-incomplete",
                        received: uploaded_chunks,
                        total: expected_upload_chunks
                    ));
                    create_cancel.set(None);
                    progress.set(None);
                    return;
                }
                progress.set(Some(ProgressState {
                    status: t!("progress-finalizing"),
                    progress: 97.0,
                }));
                let complete_result = do_xhr_post_headers(
                    &format!("{}/api/paste/{}/complete", BASE_URL, paste_id),
                    Vec::new(),
                    vec![("X-Upload-Token".to_string(), upload_token.clone())],
                    |_, _| {},
                )
                .await;
                if cancel_flag.load(Ordering::Relaxed) {
                    cancel_remote_paste(&paste_id, &upload_token).await;
                    create_cancel.set(None);
                    progress.set(None);
                    return;
                }
                match complete_result {
                    Ok(response) if response.status >= 200 && response.status < 300 => {
                        if let Some(eph) = session_ephemeral {
                            recipient_ephemerals.write().push(RecipientEphemeral {
                                paste_id: paste_id.clone(),
                                recipient_kid: eph.recipient_kid,
                                recipient_pub: eph.recipient_pub,
                                ephemeral_priv: eph.ephemeral_priv,
                                xwing_shared_secret: eph.xwing_shared_secret,
                            });
                        }
                        generated_id.set(Some(paste_id));
                        create_cancel.set(None);
                        let complete_status = t!("progress-upload-complete");
                        progress.set(Some(ProgressState {
                            status: complete_status.clone(),
                            progress: 100.0,
                        }));
                        let mut completion_progress = progress;
                        spawn(async move {
                            sleep_ms(1800).await;
                            if completion_progress
                                .read()
                                .as_ref()
                                .is_some_and(|current| current.status == complete_status)
                            {
                                completion_progress.set(None);
                            }
                        });
                    }
                    Ok(response) if response.status == 409 => {
                        let received = do_xhr_get(
                            &format!("{}/api/paste/{}/chunks", BASE_URL, paste_id),
                            vec![],
                            |_, _| {},
                        )
                        .await
                        .ok()
                        .and_then(|response| response.body)
                        .and_then(|body| bitcode::decode::<ChunkInfoResponse>(&body).ok())
                        .map(|info| info.received)
                        .unwrap_or(0);
                        popup_ctx.write().show_error(t!(
                            "error-upload-incomplete",
                            received: received,
                            total: expected_upload_chunks
                        ));
                        create_cancel.set(None);
                        progress.set(None);
                    }
                    _ => {
                        popup_ctx.write().show_error(t!(
                            "error-create-paste-failed",
                            status: "complete"
                        ));
                        create_cancel.set(None);
                        progress.set(None);
                    }
                }
            });
        }
    };

    let go_to_paste = move |_| {
        let id = sanitize_id(&bin_id_input.read().clone());
        if !id.is_empty() {
            navigator.push(Route::Paste { id });
        }
    };

    let files_size_text = move || {
        let files = selected_files.read();
        let total: u64 = files.iter().map(|f| f.size).sum();
        format!("{} files · {}", files.len(), format_size(total))
    };

    let account_mode = *encrypt_mode.read() == EncryptMode::Account;

    rsx! {
        div {
            class: if *drag_over.read() { "max-w-2xl mx-auto px-4 py-8 flex flex-col items-center justify-center min-h-[calc(100vh-3.5rem)] rounded-2xl border-2 border-dashed border-accent/50 transition-all duration-200" } else { "max-w-2xl mx-auto px-4 py-8 flex flex-col items-center justify-center min-h-[calc(100vh-3.5rem)] transition-all duration-200" },
            ondragover: move |evt| {
                evt.prevent_default();
                drag_over.set(true);
            },
            ondragleave: move |_| {
                drag_over.set(false);
            },
            ondrop: move |evt| {
                evt.prevent_default();
                drag_over.set(false);
                let mut collected = Vec::new();
                for file in evt.files() {
                    if let Some(web_file) = file.inner().downcast_ref::<web_sys::File>() {
                        collected.push(WebFile {
                            file: web_file.clone(),
                            path: file.name(),
                            content_type: file.content_type().unwrap_or_default(),
                            size: web_file.size() as u64,
                        });
                    }
                }
                if !collected.is_empty() {
                    selected_files.set(collected);
                }
            },
            h1 {
                class: "text-4xl font-bold text-text mb-10 tracking-tight animate-glow-pulse",
                {t!("app-title")}
            }

            p {
                class: "w-full max-w-xl text-center text-xl leading-relaxed text-text mb-3",
                {t!("home-tagline")}
            }
            p {
                class: "w-full max-w-xl text-center text-sm leading-relaxed text-text-secondary mb-6",
                {t!("home-intro")}
            }
            div {
                class: "w-full max-w-xl grid grid-cols-3 gap-2 mb-8 text-center",
                div {
                    class: "px-2 py-3 border-y border-border",
                    p { class: "text-accent font-semibold text-sm", {t!("feature-encrypted")} }
                    p { class: "text-xs text-muted mt-1", {t!("feature-encrypted-detail")} }
                }
                div {
                    class: "px-2 py-3 border-y border-border",
                    p { class: "text-accent font-semibold text-sm", {t!("feature-expiring")} }
                    p { class: "text-xs text-muted mt-1", {t!("feature-expiring-detail")} }
                }
                div {
                    class: "px-2 py-3 border-y border-border",
                    p { class: "text-accent font-semibold text-sm", {t!("feature-self-hosted")} }
                    p { class: "text-xs text-muted mt-1", {t!("feature-self-hosted-detail")} }
                }
            }

            if demo_mode {
                div {
                    class: "w-full max-w-xl mb-6 p-4 bg-surface border border-accent rounded-lg text-center",
                    p {
                        class: "text-sm font-semibold text-accent",
                        {t!("demo-banner-text", ttl: demo_ttl_text, size: demo_size_text)}
                    }
                }
            }

            if let Some(prog) = progress.read().as_ref() {
                div {
                    class: "fixed bottom-4 right-4 z-50 w-[calc(100vw-2rem)] max-w-xl p-4 bg-surface border border-border rounded-xl shadow-2xl",
                    role: "status",
                    aria_live: "polite",
                    div { class: "flex items-start justify-between gap-4",
                        div { class: "text-sm font-semibold text-text break-words min-w-0", "{prog.status}" }
                        div { class: "flex shrink-0 items-center gap-3",
                            span { class: "text-sm font-mono text-accent", "{prog.progress:.0}%" }
                            if create_cancel.read().is_some() {
                                button {
                                    class: "text-sm text-danger hover:text-danger-hover disabled:opacity-60 disabled:cursor-wait",
                                    disabled: create_cancel.read().as_ref().is_some_and(|flag| flag.load(Ordering::Relaxed)),
                                    onclick: move |_| { request_create_cancel(progress, create_cancel); },
                                    if create_cancel.read().as_ref().is_some_and(|flag| flag.load(Ordering::Relaxed)) {
                                        {t!("progress-cancel-requested")}
                                    } else {
                                        {t!("recipient-cancel")}
                                    }
                                }
                            }
                        }
                    }
                    div { class: "mt-3 w-full bg-elevated rounded-full h-2 overflow-hidden", role: "progressbar", aria_label: "Current paste step progress", aria_valuemin: "0", aria_valuemax: "100", aria_valuenow: format!("{:.0}", prog.progress),
                        div {
                            class: "bg-accent h-full rounded-full transition-all duration-150",
                            style: "width: {prog.progress.clamp(0.0, 100.0)}%"
                        }
                    }
                }
            }

            if account_mode && !selected_recipients.read().is_empty() {
                div {
                    class: "w-full max-w-xl mb-4 p-4 bg-accent/15 border border-accent rounded-lg space-y-2",
                    div {
                        class: "text-sm font-semibold text-accent",
                        {t!("recipient-list-title", count: selected_recipients.read().len())}
                    }
                    for (index, target) in selected_recipients.read().iter().cloned().enumerate() {
                        div {
                            key: "{target.kid_prefix_hex()}-{index}",
                            class: "flex items-center justify-between gap-2 p-2 rounded bg-surface border border-border",
                            div {
                                class: "min-w-0",
                                p { class: "text-sm font-semibold truncate", "{target.name}" }
                                p { class: "text-xs text-muted font-mono break-all", "{target.kid_prefix_hex()}" }
                            }
                            button {
                                class: "px-2 py-1 text-xs text-danger border border-border rounded",
                                onclick: move |_| {
                                    let mut list = selected_recipients.read().clone();
                                    if index < list.len() {
                                        list.remove(index);
                                    }
                                    selected_recipients.set(list);
                                },
                                {t!("recipient-cancel")}
                            }
                        }
                    }
                }
            }

            if !selected_files.read().is_empty() {
                div {
                    class: "w-full max-w-xl p-4 mb-4 bg-surface text-text rounded-lg",
                    div {
                        class: "flex justify-between items-center mb-2",
                        span {
                            class: "text-sm font-semibold",
                            {files_size_text()}
                        }
                        button {
                            class: "text-danger hover:text-danger-hover text-sm",
                            onclick: move |_| {
                                if !request_create_cancel(progress, create_cancel) {
                                    progress.set(None);
                                }
                                selected_files.set(Vec::new());
                                if let Some(document) = web_sys::window().and_then(|w| w.document()) {
                                    for id in ["file-upload", "folder-upload"] {
                                        if let Some(input) = document
                                            .get_element_by_id(id)
                                            .and_then(|element| element.dyn_into::<web_sys::HtmlInputElement>().ok())
                                        {
                                            input.set_value("");
                                        }
                                    }
                                }
                            },
                            {t!("clear")}
                        }
                    }
                    div {
                        class: "max-h-40 overflow-auto space-y-1",
                        for file in selected_files.read().iter() {
                            div {
                                key: "{file.path}",
                                class: "flex justify-between gap-3 text-sm",
                                span { class: "truncate", "{file.path}" }
                                span { class: "text-muted shrink-0", "{format_size(file.size)}" }
                            }
                        }
                    }
                }
            } else {
                textarea {
                    class: "w-full max-w-xl p-4 mb-4 bg-surface text-text rounded-lg border border-border focus:outline-none focus:ring-2 focus:ring-accent",
                    rows: "10",
                    oninput: move |evt| content.set(evt.value()),
                    placeholder: "{t!(\"home-placeholder\")}",
                    value: "{content}"
                }
            }

            div {
                class: "w-full max-w-xl mb-4",
                label {
                    class: "block text-muted text-sm font-bold mb-2",
                    "for": "file-upload",
                    {t!("choose-files")}
                }
                div {
                    class: "grid grid-cols-2 gap-3",
                    div {
                        class: "relative",
                        input {
                            class: "hidden",
                            id: "file-upload",
                            r#type: "file",
                            multiple: true,
                            onchange: move |_| {
                                async move {
                                    let input = web_sys::window()
                                        .and_then(|w| w.document())
                                        .and_then(|d| d.get_element_by_id("file-upload"))
                                        .and_then(|el| el.dyn_into::<web_sys::HtmlInputElement>().ok());
                                    if let Some(input) = input
                                        && let Some(files) = input.files()
                                    {
                                        let mut collected = Vec::new();
                                        for index in 0..files.length() {
                                            if let Some(file) = files.get(index) {
                                                collected.push(WebFile {
                                                    path: file.name(),
                                                    content_type: file.type_(),
                                                    size: file.size() as u64,
                                                    file,
                                                });
                                            }
                                        }
                                        if !collected.is_empty() {
                                            selected_files.set(collected);
                                        }
                                        input.set_value("");
                                    }
                                }
                            }
                        }
                        label {
                            class: "w-full p-4 bg-surface text-muted rounded-lg border border-border border-dashed cursor-pointer block text-center transition-all duration-200",
                            "for": "file-upload",
                            {t!("choose-file")}
                        }
                    }
                    div {
                        class: "relative",
                        input {
                            class: "hidden",
                            id: "folder-upload",
                            r#type: "file",
                            multiple: true,
                            directory: true,
                            onchange: move |_| {
                                async move {
                                    let input = web_sys::window()
                                        .and_then(|w| w.document())
                                        .and_then(|d| d.get_element_by_id("folder-upload"))
                                        .and_then(|el| el.dyn_into::<web_sys::HtmlInputElement>().ok());
                                    if let Some(input) = input
                                        && let Some(files) = input.files()
                                    {
                                        let mut collected = Vec::new();
                                        for index in 0..files.length() {
                                            if let Some(file) = files.get(index) {
                                                let relative = js_sys::Reflect::get(
                                                    &JsValue::from(file.clone()),
                                                    &JsValue::from_str("webkitRelativePath"),
                                                )
                                                .ok()
                                                .and_then(|value| value.as_string())
                                                .filter(|path| !path.is_empty());
                                                collected.push(WebFile {
                                                    path: relative.unwrap_or_else(|| file.name()),
                                                    content_type: file.type_(),
                                                    size: file.size() as u64,
                                                    file,
                                                });
                                            }
                                        }
                                        if !collected.is_empty() {
                                            selected_files.set(collected);
                                        }
                                        input.set_value("");
                                    }
                                }
                            }
                        }
                        label {
                            class: "w-full p-4 bg-surface text-muted rounded-lg border border-border border-dashed cursor-pointer block text-center transition-all duration-200",
                            "for": "folder-upload",
                            {t!("choose-folder")}
                        }
                    }
                }
            }

            div {
                class: "w-full max-w-xl mb-4",
                div {
                    class: "grid grid-cols-2 gap-1.5 bg-surface p-1.5 rounded-lg border border-border",
                    button {
                        class: if *encrypt_mode.read() == EncryptMode::Password {
                            "px-4 py-2 rounded-md bg-accent text-bg font-semibold text-sm transition-all duration-200"
                        } else {
                            "px-4 py-2 rounded-md text-muted font-semibold text-sm hover:text-text transition-all duration-200"
                        },
                        onclick: move |_| encrypt_mode.set(EncryptMode::Password),
                        {t!("encrypt-mode-password")}
                    }
                    button {
                        class: if *encrypt_mode.read() == EncryptMode::Account {
                            "px-4 py-2 rounded-md bg-accent text-bg font-semibold text-sm transition-all duration-200"
                        } else {
                            "px-4 py-2 rounded-md text-muted font-semibold text-sm hover:text-text transition-all duration-200"
                        },
                        onclick: move |_| encrypt_mode.set(EncryptMode::Account),
                        {t!("encrypt-mode-account")}
                    }
                }
            }

            if account_mode {
                div {
                    class: "w-full max-w-xl mb-4",
                    label {
                        class: "block text-muted text-sm font-bold mb-2",
                        {t!("recipient-search-label")}
                    }
                    div {
                        class: "flex gap-2",
                        input {
                            class: "flex-1 p-4 bg-surface text-text rounded-lg border border-border focus:outline-none focus:ring-2 focus:ring-accent",
                            id: "recipient-search-input",
                            placeholder: "{t!(\"recipient-search-placeholder\")}",
                            oninput: move |evt| recipient_search.set(evt.value()),
                            value: "{recipient_search}",
                        }
                        button {
                            class: "px-4 py-2 bg-elevated text-text font-semibold rounded-lg hover:bg-accent hover:text-bg transition-all duration-200",
                            id: "recipient-search-button",
                            onclick: search_recipient,
                            {t!("recipient-search-button")}
                        }
                    }
                }
            }

            div {
                class: "w-full max-w-xl mb-3 relative",
                label {
                    class: "block text-muted text-sm mb-1",
                    {t!("content-cipher")}
                }
                button {
                    r#type: "button",
                    class: "w-full p-3 bg-surface text-text rounded-lg border border-border flex items-center justify-between hover:border-accent focus:outline-none focus:ring-2 focus:ring-accent",
                    "aria-haspopup": "listbox",
                    "aria-expanded": *cipher_menu_open.read(),
                    onclick: move |_| {
                        let is_open = *cipher_menu_open.read();
                        cipher_menu_open.set(!is_open);
                    },
                    span {
                        if *use_xchacha.read() { "XChaCha20-Poly1305" } else { "ChaCha20-Poly1305" }
                    }
                    svg {
                        class: if *cipher_menu_open.read() { "w-3 h-3 rotate-180 transition-transform" } else { "w-3 h-3 transition-transform" },
                        style: "margin-inline-start: 0.5rem",
                        view_box: "0 0 24 24",
                        fill: "none",
                        stroke: "currentColor",
                        stroke_width: "1.5",
                        stroke_linecap: "round",
                        stroke_linejoin: "round",
                        "aria-hidden": "true",
                        path { d: "m6 9 6 6 6-6" }
                    }
                }
                if *cipher_menu_open.read() {
                    div {
                        class: "absolute z-20 w-full mt-1 p-1 bg-surface text-text rounded-lg border border-border shadow-lg",
                        role: "listbox",
                        button {
                            r#type: "button",
                            role: "option",
                            "aria-selected": !*use_xchacha.read(),
                            class: if !*use_xchacha.read() { "w-full p-3 rounded-md text-left bg-accent/15 text-accent" } else { "w-full p-3 rounded-md text-left hover:bg-elevated" },
                            onclick: move |_| {
                                use_xchacha.set(false);
                                cipher_menu_open.set(false);
                            },
                            "ChaCha20-Poly1305"
                        }
                        button {
                            r#type: "button",
                            role: "option",
                            "aria-selected": *use_xchacha.read(),
                            class: if *use_xchacha.read() { "w-full p-3 rounded-md text-left bg-accent/15 text-accent" } else { "w-full p-3 rounded-md text-left hover:bg-elevated" },
                            onclick: move |_| {
                                use_xchacha.set(true);
                                cipher_menu_open.set(false);
                            },
                            "XChaCha20-Poly1305"
                        }
                    }
                }
            }
            if !account_mode {
                input {
                    class: "w-full max-w-xl p-4 bg-surface text-text rounded-lg border border-border focus:outline-none focus:ring-2 focus:ring-accent",
                    r#type: "password",
                    placeholder: "{t!(\"password-placeholder\")}",
                    autocomplete: "new-password",
                    oninput: move |evt| password_input.set(evt.value()),
                    value: "{password_input}",
                }
                p {
                    class: "w-full max-w-xl text-xs text-muted mb-4 text-right",
                    {t!("password-auto-gen-hint")}
                }
            }
            div {
                class: "w-full max-w-xl flex flex-col sm:flex-row gap-4 mb-4",
                if !account_mode {
                    div {
                        class: "flex-1",
                    label {
                        class: "block text-muted text-sm font-bold mb-2",
                        {t!("try-count-label")}
                    }
                    div {
                        class: "grid grid-cols-3 gap-1.5 mb-2",
                        button {
                            class: if try_count_preset.read().as_str() == "1" { "px-3 py-1.5 bg-accent text-bg text-sm font-semibold rounded text-center" } else { "px-3 py-1.5 bg-surface text-muted text-sm font-semibold rounded border border-border text-center" },
                            onclick: move |_| try_count_preset.set("1".to_string()),
                            "1"
                        }
                        button {
                            class: if try_count_preset.read().as_str() == "5" { "px-3 py-1.5 bg-accent text-bg text-sm font-semibold rounded text-center" } else { "px-3 py-1.5 bg-surface text-muted text-sm font-semibold rounded border border-border text-center" },
                            onclick: move |_| try_count_preset.set("5".to_string()),
                            "5"
                        }
                        button {
                            class: if try_count_preset.read().as_str() == "25" { "px-3 py-1.5 bg-accent text-bg text-sm font-semibold rounded text-center" } else { "px-3 py-1.5 bg-surface text-muted text-sm font-semibold rounded border border-border text-center" },
                            onclick: move |_| try_count_preset.set("25".to_string()),
                            "25"
                        }
                        button {
                            class: if try_count_preset.read().as_str() == "custom" { "col-span-3 px-3 py-1.5 bg-accent text-bg text-sm font-semibold rounded text-center mt-1" } else { "col-span-3 px-3 py-1.5 bg-surface text-muted text-sm font-semibold rounded border border-border text-center mt-1" },
                            onclick: move |_| try_count_preset.set("custom".to_string()),
                            {t!("ttl-custom")}
                        }
                    }
                    if try_count_preset.read().as_str() == "custom" {
                        input {
                            class: "w-full p-4 bg-surface text-text rounded-lg border border-border focus:outline-none focus:ring-2 focus:ring-accent",
                            r#type: "number",
                            oninput: move |evt| try_count_custom.set(evt.value()),
                            value: "{try_count_custom}",
                        }
                    }
                }
                }
                div {
                    class: "flex-1",
                    label {
                        class: "block text-muted text-sm font-bold mb-2",
                        {t!("ttl-label")}
                    }
                    div {
                        class: "grid grid-cols-3 gap-1.5 mb-2",
                        {ttl_presets.iter().map(|(value, label)| {
                            let value_str = value.to_string();
                            let base_cls = if ttl_preset.read().as_str() == value_str {
                                "px-3 py-1.5 bg-accent text-bg text-sm font-semibold rounded text-center"
                            } else {
                                "px-3 py-1.5 bg-surface text-muted text-sm font-semibold rounded border border-border text-center"
                            };
                            let cls = if ttl_presets.len() == 1 {
                                format!("{} col-span-3", base_cls)
                            } else {
                                base_cls.to_string()
                            };
                            rsx! {
                                button {
                                    class: "{cls}",
                                    onclick: move |_| ttl_preset.set(value_str.clone()),
                                    "{label}"
                                }
                            }
                        })}
                        button {
                            class: if ttl_preset.read().as_str() == "custom" { "col-span-3 px-3 py-1.5 bg-accent text-bg text-sm font-semibold rounded text-center mt-1" } else { "col-span-3 px-3 py-1.5 bg-surface text-muted text-sm font-semibold rounded border border-border text-center mt-1" },
                            onclick: move |_| ttl_preset.set("custom".to_string()),
                            {t!("ttl-custom")}
                        }
                    }
                    if ttl_preset.read().as_str() == "custom" {
                        input {
                            class: "w-full p-4 bg-surface text-text rounded-lg border border-border focus:outline-none focus:ring-2 focus:ring-accent",
                            r#type: "number",
                            oninput: move |evt| ttl_custom.set(evt.value()),
                            value: "{ttl_custom}",
                            max: stats.read().as_ref().map(|s| s.max_ttl_seconds).unwrap_or(43200)
                        }
                    }
                }
            }
            div {
                class: "w-full max-w-xl flex items-center gap-6 mb-4",
                div {
                    class: "flex items-center gap-2",
                    input {
                        r#type: "checkbox",
                        id: "no-download",
                        oninput: move |evt| disable_download.set(evt.checked()),
                    }
                    label {
                        "for": "no-download",
                        class: "text-sm text-muted select-none",
                        {t!("disable-download")}
                    }
                }
                div {
                    class: "flex items-center gap-2",
                    input {
                        r#type: "checkbox",
                        id: "burn-after",
                        checked: *burn_after_read.read() || (!account_mode && password_input.read().is_empty()),
                        disabled: !account_mode && password_input.read().is_empty(),
                        oninput: move |evt| burn_after_read.set(evt.checked()),
                    }
                    label {
                        "for": "burn-after",
                        class: "text-sm text-muted select-none",
                        {t!("burn-after-read")}
                    }
                }
            }
            button {
                class: "px-6 py-3 bg-accent text-bg font-semibold rounded-lg shadow-md hover:bg-accent-hover focus:outline-none focus:ring-2 focus:ring-accent focus:ring-offset-2",
                onclick: create_paste,
                {t!("create-paste")}
            }

            {generated_id.read().as_ref().map(|id| {
                let password = password_input.read().clone();
                let is_auto = *auto_generated.read();
                let is_password_mode = *encrypt_mode.read() == EncryptMode::Password;
                let include_password = *include_password_in_url.read()
                    && is_password_mode
                    && !password.is_empty();
                let origin = web_sys::window()
                    .and_then(|w| w.location().origin().ok())
                    .unwrap_or_else(|| BASE_URL.to_string());
                let paste_url = format!("{}/paste/{}{}", origin, id, if include_password {
                    format!("#{}", password)
                } else {
                    String::new()
                });
                rsx!{
                    div {
                        role: "status",
                        aria_live: "polite",
                        class: "mt-5 rounded-xl border border-border border-t-4 border-t-success bg-surface p-4 text-text shadow-lg sm:p-5",
                        div {
                            class: "mb-4 flex items-center gap-3 border-b border-border pb-4",
                            span {
                                class: "flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-success/15 text-success text-lg font-bold",
                                "✓"
                            }
                            div {
                                p { class: "font-semibold text-lg leading-tight", {{t!("paste-created")}} }
                                p { class: "mt-1 text-sm text-text-secondary", {t!("remember-password")} }
                            }
                        }
                        if is_password_mode {
                            div {
                                class: "mb-4 space-y-2",
                                label {
                                    class: "flex items-start gap-2 text-sm text-text",
                                    input {
                                        class: "mt-1 accent-accent",
                                        r#type: "checkbox",
                                        id: "include-password-in-url",
                                        checked: *include_password_in_url.read(),
                                        oninput: move |evt| include_password_in_url.set(evt.checked()),
                                    }
                                    span { {t!("include-password-in-url")} }
                                }
                                if *include_password_in_url.read() {
                                    div {
                                        role: "alert",
                                        class: "flex items-start gap-2 rounded-md border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger",
                                        span { class: "shrink-0 font-bold", "!" }
                                        p { {t!("password-url-warning")} }
                                    }
                                }
                            }
                        }
                        div {
                            class: "flex flex-col gap-4 sm:flex-row sm:items-start",
                            div {
                                class: "min-w-0 flex-1",
                                div {
                                    class: "flex flex-wrap items-center justify-between gap-2",
                                    p { class: "text-sm font-medium text-text", {t!("full-link")} }
                                    button {
                                        class: "rounded-md bg-accent px-3 py-1.5 text-xs font-semibold text-bg hover:bg-accent-hover focus:outline-none focus:ring-2 focus:ring-accent focus:ring-offset-2 focus:ring-offset-surface transition-colors",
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
                                }
                                input {
                                    class: "mt-2 w-full rounded-md border border-border bg-bg px-3 py-2.5 text-sm text-text font-mono focus:outline-none focus:ring-2 focus:ring-accent",
                                    value: "{paste_url}",
                                    readonly: "true",
                                    onclick: move |_| {},
                                }
                                div {
                                    class: "mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2",
                                    div {
                                        p { class: "text-xs font-medium text-text-secondary", {t!("paste-id-label")} }
                                        input {
                                            class: "mt-1.5 w-full rounded-md border border-border bg-bg px-3 py-2 text-sm text-text font-mono",
                                            value: "{id}",
                                            readonly: "true",
                                        }
                                    }
                                    if is_auto {
                                        div {
                                            p { class: "text-xs font-medium text-text-secondary", {t!("passcode-label")} }
                                            input {
                                                class: "mt-1.5 w-full rounded-md border border-border bg-bg px-3 py-2 text-sm text-text font-mono",
                                                value: "{password}",
                                                readonly: "true",
                                            }
                                            p {
                                                class: "mt-2 rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-xs text-warning",
                                                {t!("burn-required-auto-password")}
                                            }
                                        }
                                    }
                                }
                            }
                            QrCode { url: paste_url.clone() }
                        }
                    }
                }
            })}

            div {
                class: "mt-8 w-full max-w-xl",
                h2 {
                    class: "text-2xl font-bold text-text mb-4",
                    {t!("view-existing-paste")}
                }
                input {
                    class: "w-full p-4 mb-4 bg-surface text-text rounded-lg border border-border focus:outline-none focus:ring-2 focus:ring-accent",
                    r#type: "text",
                    placeholder: "{t!(\"enter-paste-id\")}",
                    oninput: move |evt| bin_id_input.set(sanitize_id(&evt.value())),
                    value: "{bin_id_input}",
                }
                button {
                    class: "px-6 py-3 bg-accent text-bg font-semibold rounded-lg hover:bg-accent-hover focus:outline-none focus:ring-2 focus:ring-accent focus:ring-offset-2 transition-all duration-200",
                    onclick: go_to_paste,
                    {t!("view-paste")}
                }
            }

            div {
                class: "mt-8 w-full max-w-xl p-6 bg-surface rounded-lg",
                h2 {
                    class: "text-xl font-bold text-text mb-4 text-center",
                    {t!("stats-title")}
                }
                p {
                    class: "text-xs text-muted text-center mb-4",
                    {t!("stats-description")}
                }
                h3 {
                    class: "text-sm font-semibold text-text text-center",
                    {t!("all-time")}
                }
                div {
                    class: "grid grid-cols-3 gap-4 text-center",
                    div {
                        p { class: "text-2xl font-bold text-text", "{format_count(stats.read().as_ref().map(|s| s.pastes_all_time).unwrap_or(0))}" }
                        p { class: "text-sm text-muted", {t!("created")} }
                    }
                    div {
                        p { class: "text-2xl font-bold text-success", "{format_count(stats.read().as_ref().map(|s| s.requests_success_all_time).unwrap_or(0))}" }
                        p { class: "text-sm text-muted", {t!("decrypted")} }
                    }
                    div {
                        p { class: "text-2xl font-bold text-danger", "{format_count(stats.read().as_ref().map(|s| s.requests_fail_all_time).unwrap_or(0))}" }
                        p { class: "text-sm text-muted", {t!("wrong-password")} }
                    }
                }
                div {
                    class: "border-t border-border my-4"
                }
                h3 {
                    class: "text-sm font-semibold text-muted text-center mb-2",
                    {t!("today")}
                }
                div {
                    class: "grid grid-cols-3 gap-4 text-center",
                    div {
                        p { class: "text-2xl font-bold text-text", "{format_count(stats.read().as_ref().map(|s| s.pastes_daily).unwrap_or(0))}" }
                        p { class: "text-sm text-muted", {t!("created")} }
                    }
                    div {
                        p { class: "text-2xl font-bold text-success", "{format_count(stats.read().as_ref().map(|s| s.requests_success_daily).unwrap_or(0))}" }
                        p { class: "text-sm text-muted", {t!("decrypted")} }
                    }
                    div {
                        p { class: "text-2xl font-bold text-danger", "{format_count(stats.read().as_ref().map(|s| s.requests_fail_daily).unwrap_or(0))}" }
                        p { class: "text-sm text-muted", {t!("wrong-password")} }
                    }
                }
            }
        }
    }
}
