use crate::account::use_account;
use crate::bundle_web::{BundleInput, WebFile};
use crate::capsule_online_web::{export_to_online, import_from_online};
use crate::capsule_web::{
    LocalCapsuleEntry, LocalStorage, OpenedLocalCapsule, create_local_capsule, download_file_bytes,
    download_tar_parts, export_local_capsule, export_local_capsule_by_id,
    export_recipient_public_key_file, extract_local_file, extract_local_tar, import_capsule_file,
    list_local_capsules, open_local_capsule, update_local_keyring,
};
use crate::components::PopupContext;
use crate::pwa::{is_online, offline_ready};
use crate::utils::sleep_ms;
use dioxus::prelude::*;
use dioxus_i18n::t;
use gloo_file::futures::read_as_text;
use mitsuzo_bundle::BundleKind;
use mitsuzo_capsule::{
    CredentialSet, ProtectionSpec, RecipientPublicKey, SLOT_SCHEME_PASSWORD,
    SLOT_SCHEME_RECIPIENT_XWING, SLOT_SCHEME_RECIPIENT_XWING_PASSWORD,
};
use mitsuzo_core::derive_xwing_account_public_key;
use mitsuzo_types::CipherSuite;
use std::collections::BTreeSet;
use wasm_bindgen::JsCast;
use web_sys::HtmlInputElement;

const RECIPIENTS_STORAGE_KEY: &str = "mitsuzo-local-recipients";

#[derive(Clone)]
enum PendingProtection {
    Password {
        password: String,
        public_hint: Option<String>,
    },
    Recipient {
        recipient: RecipientPublicKey,
        password: Option<String>,
        public_hint: Option<String>,
        private_hint: Option<String>,
    },
}

impl PendingProtection {
    fn label(&self) -> String {
        match self {
            Self::Password { public_hint, .. } => match public_hint {
                Some(hint) if !hint.is_empty() => format!("Password slot · hint: {hint}"),
                _ => "Password slot".to_string(),
            },
            Self::Recipient {
                recipient,
                password,
                public_hint,
                ..
            } => {
                let name = recipient.name.as_deref().unwrap_or("recipient");
                let kind = if password.is_some() {
                    "recipient + password slot"
                } else {
                    "recipient slot"
                };
                let hint = public_hint
                    .as_ref()
                    .filter(|hint| !hint.is_empty())
                    .map(|hint| format!(" · hint: {hint}"))
                    .unwrap_or_default();
                format!("{kind} · {name} ({}){hint}", &recipient.kid_hex()[..12])
            }
        }
    }

    fn to_spec(&self) -> ProtectionSpec {
        match self {
            Self::Password {
                password,
                public_hint,
            } => ProtectionSpec::Password {
                password: password.clone(),
                public_hint: public_hint.clone(),
            },
            Self::Recipient {
                recipient,
                password: Some(password),
                public_hint,
                private_hint,
            } => ProtectionSpec::RecipientPassword {
                recipient: recipient.clone(),
                password: password.clone(),
                public_hint: public_hint.clone(),
                private_hint: private_hint.clone(),
            },
            Self::Recipient {
                recipient,
                password: None,
                public_hint,
                private_hint,
            } => ProtectionSpec::Recipient {
                recipient: recipient.clone(),
                public_hint: public_hint.clone(),
                private_hint: private_hint.clone(),
            },
        }
    }
}

fn nonempty_hint(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn load_recipients() -> Vec<RecipientPublicKey> {
    let Some(storage) = web_sys::window().and_then(|window| window.local_storage().ok().flatten())
    else {
        return Vec::new();
    };
    let Some(raw) = storage.get_item(RECIPIENTS_STORAGE_KEY).ok().flatten() else {
        return Vec::new();
    };
    let Ok(items) = serde_json::from_str::<Vec<String>>(&raw) else {
        return Vec::new();
    };
    items
        .into_iter()
        .filter_map(|item| RecipientPublicKey::from_json(&item).ok())
        .collect()
}

fn save_recipients(recipients: &[RecipientPublicKey]) {
    let Some(storage) = web_sys::window().and_then(|window| window.local_storage().ok().flatten())
    else {
        return;
    };
    let mut encoded = Vec::new();
    for recipient in recipients {
        if let Ok(json) = recipient.to_json()
            && !encoded.contains(&json)
        {
            encoded.push(json);
        }
    }
    if let Ok(raw) = serde_json::to_string(&encoded) {
        let _ = storage.set_item(RECIPIENTS_STORAGE_KEY, &raw);
    }
}

fn scheme_label(scheme: u16) -> &'static str {
    match scheme {
        SLOT_SCHEME_PASSWORD => "Password",
        SLOT_SCHEME_RECIPIENT_XWING => "Recipient (X-Wing)",
        SLOT_SCHEME_RECIPIENT_XWING_PASSWORD => "Recipient + password",
        _ => "Unsupported",
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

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

#[derive(Clone, Debug)]
struct LocalProgress {
    status: String,
    progress: f32,
}

async fn refresh_storage(
    mut entries: Signal<Vec<LocalCapsuleEntry>>,
    mut storage_label: Signal<String>,
    mut storage_error: Signal<Option<String>>,
    mut usage: Signal<String>,
) {
    match list_local_capsules().await {
        Ok((storage, list)) => {
            storage_label.set(storage.kind().label().to_string());
            storage_error.set(None);
            entries.set(list);
            match LocalStorage::estimate().await {
                Ok((used, quota)) if quota > 0 => {
                    usage.set(format!(
                        "{} used of {}",
                        format_size(used),
                        format_size(quota)
                    ));
                }
                Ok((used, _)) => usage.set(format!("{} used", format_size(used))),
                Err(_) => usage.set(String::new()),
            }
        }
        Err(error) => {
            storage_label.set("unavailable".to_string());
            storage_error.set(Some(error));
        }
    }
}

fn parse_slot_id(value: &str) -> Option<[u8; 16]> {
    if value.len() != 32 {
        return None;
    }
    let bytes = value.as_bytes();
    let mut out = [0u8; 16];
    for index in 0..16 {
        let pair = std::str::from_utf8(&bytes[index * 2..index * 2 + 2]).ok()?;
        out[index] = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

#[component]
pub fn local_view() -> Element {
    let mut popup_ctx = use_context::<Signal<PopupContext>>();
    let account = use_account();

    let entries = use_signal(Vec::<LocalCapsuleEntry>::new);
    let storage_label = use_signal(|| "Checking local storage...".to_string());
    let storage_error = use_signal(|| Option::<String>::None);
    let storage_usage = use_signal(String::new);

    let mut content = use_signal(String::new);
    let mut selected_files = use_signal(Vec::<WebFile>::new);
    let mut cipher_xchacha = use_signal(|| true);

    let mut recipients = use_signal(load_recipients);
    let mut recipient_selected = use_signal(|| Option::<usize>::None);
    let mut recipient_use_password = use_signal(|| false);
    let mut recipient_password = use_signal(String::new);
    let mut recipient_password_confirm = use_signal(String::new);
    let mut recipient_public_hint = use_signal(String::new);
    let mut recipient_private_hint = use_signal(String::new);

    let mut slot_password = use_signal(String::new);
    let mut slot_password_confirm = use_signal(String::new);
    let mut slot_public_hint = use_signal(String::new);
    let mut pending_protections = use_signal(Vec::<PendingProtection>::new);

    let mut local_progress = use_signal(|| Option::<LocalProgress>::None);
    let mut status_message = use_signal(String::new);

    let mut open_id = use_signal(|| Option::<String>::None);
    let mut open_password = use_signal(String::new);
    let mut open_error = use_signal(|| Option::<String>::None);
    let mut opened = use_signal(|| Option::<OpenedLocalCapsule>::None);
    let mut private_hints = use_signal(Vec::<(String, String)>::new);

    let mut new_password = use_signal(String::new);
    let mut new_password_confirm = use_signal(String::new);
    let mut new_password_hint = use_signal(String::new);
    let mut rewrap_target = use_signal(String::new);
    let mut rewrap_password = use_signal(String::new);
    let mut rewrap_password_confirm = use_signal(String::new);
    let mut rewrap_hint = use_signal(String::new);
    let mut mgmt_recipient_selected = use_signal(|| Option::<usize>::None);
    let mut mgmt_recipient_password = use_signal(String::new);
    let mut mgmt_recipient_private_hint = use_signal(String::new);
    let mut mgmt_recipient_public_hint = use_signal(String::new);
    let mut mgmt_recipient_use_password = use_signal(|| false);

    let mut online_delivery_password = use_signal(String::new);
    let mut online_ttl = use_signal(|| "3600".to_string());
    let mut online_tries = use_signal(|| "5".to_string());
    let mut online_paste_id = use_signal(String::new);
    let mut online_paste_password = use_signal(String::new);
    let mut online_busy = use_signal(|| false);
    let mut online_progress = use_signal(|| Option::<LocalProgress>::None);
    let mut offline_status = use_signal(|| (false, "Checking offline cache...".to_string()));

    use_future(move || async move {
        refresh_storage(entries, storage_label, storage_error, storage_usage).await;
        let mut ready = false;
        for _ in 0..20 {
            ready = offline_ready().await;
            if ready {
                break;
            }
            sleep_ms(250).await;
        }
        let online = is_online();
        let label = if ready {
            if online {
                "Offline ready — static shell precached"
            } else {
                "Offline — local mode ready"
            }
        } else if online {
            "Online — caching for offline use"
        } else {
            "Offline — cache not ready"
        };
        offline_status.set((ready, label.to_string()));
    });

    let refresh = move |_| {
        spawn(async move {
            refresh_storage(entries, storage_label, storage_error, storage_usage).await;
        });
    };

    let add_password_protection = move |_| {
        let password = slot_password.read().clone();
        let confirm = slot_password_confirm.read().clone();
        if password.is_empty() {
            popup_ctx.write().show_error(t!("error-password-empty"));
            return;
        }
        if password != confirm {
            popup_ctx
                .write()
                .show_error(t!("account-password-mismatch"));
            return;
        }
        let public_hint = nonempty_hint(&slot_public_hint.read());
        pending_protections
            .write()
            .push(PendingProtection::Password {
                password,
                public_hint,
            });
        slot_password.set(String::new());
        slot_password_confirm.set(String::new());
        slot_public_hint.set(String::new());
    };

    let add_recipient_protection = move |_| {
        let Some(index) = *recipient_selected.read() else {
            popup_ctx
                .write()
                .show_error("Select an imported recipient public key first");
            return;
        };
        let Some(recipient) = recipients.read().get(index).cloned() else {
            popup_ctx
                .write()
                .show_error("Select an imported recipient public key first");
            return;
        };
        let use_password = *recipient_use_password.read();
        let password = recipient_password.read().clone();
        let confirm = recipient_password_confirm.read().clone();
        if use_password {
            if password.is_empty() {
                popup_ctx.write().show_error(t!("error-password-empty"));
                return;
            }
            if password != confirm {
                popup_ctx
                    .write()
                    .show_error(t!("account-password-mismatch"));
                return;
            }
        }
        pending_protections
            .write()
            .push(PendingProtection::Recipient {
                recipient,
                password: if use_password { Some(password) } else { None },
                public_hint: nonempty_hint(&recipient_public_hint.read()),
                private_hint: nonempty_hint(&recipient_private_hint.read()),
            });
        recipient_password.set(String::new());
        recipient_password_confirm.set(String::new());
        recipient_public_hint.set(String::new());
        recipient_private_hint.set(String::new());
        recipient_use_password.set(false);
    };

    let export_my_key = move |_| {
        let Some(session) = account.read().clone() else {
            popup_ctx
                .write()
                .show_error("Unlock your account first to export your recipient public key");
            return;
        };
        let result = (|| -> Result<(), String> {
            let xwing = derive_xwing_account_public_key(&session.scalar)?;
            let recipient =
                RecipientPublicKey::new(Some(session.name.clone()), xwing, Some(session.pubkey))
                    .map_err(|error| error.to_string())?;
            export_recipient_public_key_file(&recipient)
        })();
        match result {
            Ok(()) => popup_ctx
                .write()
                .show_success("Recipient public key exported"),
            Err(error) => popup_ctx.write().show_error(error),
        }
    };

    let import_recipient_key = move |_| {
        spawn(async move {
            let input = web_sys::window()
                .and_then(|window| window.document())
                .and_then(|document| document.get_element_by_id("recipient-key-upload"))
                .and_then(|element| element.dyn_into::<HtmlInputElement>().ok());
            let Some(input) = input else {
                return;
            };
            let Some(files) = input.files() else {
                return;
            };
            let Some(file) = files.get(0) else {
                return;
            };
            let blob: web_sys::Blob = file.into();
            let gloo: gloo_file::Blob = blob.into();
            let text = match read_as_text(&gloo).await {
                Ok(text) => text,
                Err(error) => {
                    popup_ctx
                        .write()
                        .show_error(format!("Failed to read recipient key: {error:?}"));
                    input.set_value("");
                    return;
                }
            };
            match RecipientPublicKey::from_json(&text) {
                Ok(recipient) => {
                    let mut list = recipients.read().clone();
                    if list.iter().any(|item| item.kid == recipient.kid) {
                        popup_ctx
                            .write()
                            .show_error("This recipient public key is already imported");
                    } else {
                        list.push(recipient);
                        save_recipients(&list);
                        recipients.set(list);
                        popup_ctx
                            .write()
                            .show_success("Recipient public key imported");
                    }
                }
                Err(error) => popup_ctx
                    .write()
                    .show_error(format!("Invalid recipient key: {error}")),
            }
            input.set_value("");
        });
    };

    let create_capsule_action = move |_| {
        spawn(async move {
            let protections: Vec<ProtectionSpec> = pending_protections
                .read()
                .iter()
                .map(PendingProtection::to_spec)
                .collect();
            if protections.is_empty() {
                popup_ctx
                    .write()
                    .show_error("Add at least one key protection (password or recipient)");
                return;
            }
            let files = selected_files.read().clone();
            let (kind, inputs) = if files.is_empty() {
                let text = content.read().clone();
                if text.is_empty() {
                    popup_ctx.write().show_error(t!("error-content-empty"));
                    return;
                }
                (
                    BundleKind::Text,
                    vec![BundleInput::Memory {
                        path: "paste.txt".to_string(),
                        content_type: "text/plain; charset=utf-8".to_string(),
                        bytes: text.into_bytes(),
                    }],
                )
            } else {
                (
                    BundleKind::Files,
                    files.into_iter().map(BundleInput::File).collect::<Vec<_>>(),
                )
            };
            let cipher = if *cipher_xchacha.read() {
                CipherSuite::XChaCha20Poly1305
            } else {
                CipherSuite::ChaCha20Poly1305
            };
            let storage = match LocalStorage::open().await {
                Ok(storage) => storage,
                Err(error) => {
                    popup_ctx.write().show_error(error);
                    return;
                }
            };
            local_progress.set(Some(LocalProgress {
                status: "Preparing local capsule...".to_string(),
                progress: 0.0,
            }));
            let result = create_local_capsule(
                &storage,
                kind,
                &inputs,
                cipher,
                protections,
                |status, progress| {
                    local_progress.set(Some(LocalProgress { status, progress }));
                },
            )
            .await;
            local_progress.set(None);
            match result {
                Ok(id) => {
                    pending_protections.set(Vec::new());
                    slot_password.set(String::new());
                    slot_password_confirm.set(String::new());
                    slot_public_hint.set(String::new());
                    recipient_password.set(String::new());
                    recipient_password_confirm.set(String::new());
                    recipient_private_hint.set(String::new());
                    recipient_use_password.set(false);
                    status_message.set(format!("Stored encrypted capsule {id} locally"));
                    popup_ctx
                        .write()
                        .show_success("Capsule created and stored locally");
                    refresh_storage(entries, storage_label, storage_error, storage_usage).await;
                }
                Err(error) => popup_ctx.write().show_error(error),
            }
        });
    };

    let import_capsule_action = move |_| {
        spawn(async move {
            let input = web_sys::window()
                .and_then(|window| window.document())
                .and_then(|document| document.get_element_by_id("capsule-file-upload"))
                .and_then(|element| element.dyn_into::<HtmlInputElement>().ok());
            let Some(input) = input else {
                return;
            };
            let Some(files) = input.files() else {
                return;
            };
            let Some(file) = files.get(0) else {
                return;
            };
            let storage = match LocalStorage::open().await {
                Ok(storage) => storage,
                Err(error) => {
                    popup_ctx.write().show_error(error);
                    input.set_value("");
                    return;
                }
            };
            match import_capsule_file(&storage, file).await {
                Ok(id) => {
                    popup_ctx
                        .write()
                        .show_success(format!("Imported capsule {id}"));
                    refresh_storage(entries, storage_label, storage_error, storage_usage).await;
                }
                Err(error) => popup_ctx.write().show_error(error),
            }
            input.set_value("");
        });
    };

    let open_capsule_action = move |_| {
        spawn(async move {
            let Some(id) = open_id.read().clone() else {
                return;
            };
            let password = open_password.read().clone();
            let account_session = account.read().clone();
            let mut credentials = CredentialSet::new();
            if !password.is_empty() {
                credentials = credentials.add_password(password);
            }
            if let Some(session) = account_session.as_ref() {
                credentials = credentials.add_recipient_seed(session.scalar);
            }
            if credentials.is_empty() {
                popup_ctx
                    .write()
                    .show_error("Enter a capsule password or unlock your recipient account");
                return;
            }
            let storage = match LocalStorage::open().await {
                Ok(storage) => storage,
                Err(error) => {
                    popup_ctx.write().show_error(error);
                    return;
                }
            };
            match open_local_capsule(&storage, &id, &credentials).await {
                Ok(opened_capsule) => {
                    let mut hints = Vec::new();
                    if let Some(session) = account_session.as_ref() {
                        let recipient_creds =
                            CredentialSet::new().add_recipient_seed(session.scalar);
                        for info in opened_capsule.opened.keyring.slot_infos() {
                            if info.has_private_hint
                                && let Ok(Some(hint)) = opened_capsule
                                    .opened
                                    .keyring
                                    .decrypt_private_hint(info.slot_id, &recipient_creds)
                            {
                                hints.push((hex(&info.slot_id), hint));
                            }
                        }
                    }
                    open_error.set(None);
                    open_password.set(String::new());
                    private_hints.set(hints);
                    opened.set(Some(opened_capsule));
                }
                Err(error) => {
                    opened.set(None);
                    open_error.set(Some(error));
                }
            }
        });
    };

    let entries_snapshot = entries.read().clone();
    let pending_snapshot = pending_protections.read().clone();
    let recipients_snapshot = recipients.read().clone();
    let open_id_snapshot = open_id.read().clone();
    let opened_snapshot = opened.read().clone();

    rsx! {
        div {
            class: "max-w-4xl mx-auto px-4 py-8 space-y-8",
            div {
                class: "flex flex-wrap items-start justify-between gap-4",
                div {
                    h1 { class: "text-3xl font-bold tracking-tight", {t!("local-title")} }
                    p { class: "text-sm text-muted mt-2 max-w-xl", {t!("local-intro")} }
                }
                div {
                    class: if offline_status.read().0 { "px-3 py-1.5 rounded-full border border-success/40 bg-success/10 text-success text-xs font-semibold" } else { "px-3 py-1.5 rounded-full border border-warning/40 bg-warning/10 text-warning text-xs font-semibold" },
                    id: "offline-readiness",
                    "data-ready": "{offline_status.read().0}",
                    "{offline_status.read().1}"
                }
            }

            div {
                class: "p-4 rounded-lg border border-warning/40 bg-warning/10 text-sm text-warning",
                role: "note",
                {t!("local-offline-policy-warning")}
            }

            div {
                class: "p-4 rounded-lg bg-surface border border-border",
                div { class: "flex flex-wrap items-center justify-between gap-2",
                    p {
                        class: "text-sm font-semibold",
                        span { {format!("{}: ", t!("local-storage"))} }
                        span { id: "local-storage-kind", "{storage_label}" }
                    }
                    p { class: "text-xs text-muted", id: "local-storage-usage", "{storage_usage}" }
                }
                if let Some(error) = storage_error.read().as_ref() {
                    p { class: "mt-2 text-sm text-danger", "{error}" }
                }
                p { class: "mt-2 text-xs text-muted", {t!("local-storage-desc")} }
            }

            div {
                class: "p-5 rounded-xl bg-surface border border-border",
                h2 { class: "text-xl font-semibold mb-3", {t!("local-create-title")} }
                if !selected_files.read().is_empty() {
                    div {
                        class: "mb-3 p-3 rounded-lg bg-bg border border-border",
                        div { class: "flex justify-between items-center mb-2",
                            span {
                                class: "text-sm font-semibold",
                                "{selected_files.read().len()} files · {format_size(selected_files.read().iter().map(|f| f.size).sum())}"
                            }
                            button {
                                class: "text-sm text-danger",
                                onclick: move |_| selected_files.set(Vec::new()),
                                {t!("clear")}
                            }
                        }
                        div {
                            class: "max-h-32 overflow-auto space-y-1 text-xs",
                            for file in selected_files.read().iter() {
                                div { key: "{file.path}", class: "flex justify-between gap-2",
                                    span { class: "truncate", "{file.path}" }
                                    span { class: "text-muted", "{format_size(file.size)}" }
                                }
                            }
                        }
                    }
                } else {
                    textarea {
                        class: "w-full p-3 mb-3 bg-bg text-text rounded-lg border border-border focus:outline-none focus:ring-2 focus:ring-accent",
                        id: "local-content",
                        rows: "4",
                        placeholder: "{t!(\"home-placeholder\")}",
                        value: "{content}",
                        oninput: move |evt| content.set(evt.value()),
                    }
                }
                div {
                    class: "flex flex-wrap gap-3 mb-4",
                    div {
                        class: "relative",
                        input {
                            class: "hidden",
                            id: "local-file-upload",
                            r#type: "file",
                            multiple: true,
                            onchange: move |_| {
                                async move {
                                    let input = web_sys::window()
                                        .and_then(|window| window.document())
                                        .and_then(|document| document.get_element_by_id("local-file-upload"))
                                        .and_then(|element| element.dyn_into::<HtmlInputElement>().ok());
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
                            class: "px-4 py-2 bg-elevated text-text rounded-lg border border-border cursor-pointer inline-block text-sm",
                            "for": "local-file-upload",
                            {t!("choose-files")}
                        }
                    }
                    div {
                        class: "relative",
                        input {
                            class: "hidden",
                            id: "local-folder-upload",
                            r#type: "file",
                            multiple: true,
                            directory: true,
                            onchange: move |_| {
                                async move {
                                    let input = web_sys::window()
                                        .and_then(|window| window.document())
                                        .and_then(|document| document.get_element_by_id("local-folder-upload"))
                                        .and_then(|element| element.dyn_into::<HtmlInputElement>().ok());
                                    if let Some(input) = input
                                        && let Some(files) = input.files()
                                    {
                                        let mut collected = Vec::new();
                                        for index in 0..files.length() {
                                            if let Some(file) = files.get(index) {
                                                let relative = js_sys::Reflect::get(
                                                    &wasm_bindgen::JsValue::from(file.clone()),
                                                    &wasm_bindgen::JsValue::from_str("webkitRelativePath"),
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
                            class: "px-4 py-2 bg-elevated text-text rounded-lg border border-border cursor-pointer inline-block text-sm",
                            "for": "local-folder-upload",
                            {t!("choose-folder")}
                        }
                    }
                    div {
                        class: "relative",
                        input {
                            class: "hidden",
                            id: "capsule-file-upload",
                            r#type: "file",
                            accept: ".mitsu,application/vnd.mitsuzo.capsule,application/octet-stream",
                            onchange: import_capsule_action,
                        }
                        label {
                            class: "px-4 py-2 bg-elevated text-text rounded-lg border border-border cursor-pointer inline-block text-sm",
                            "for": "capsule-file-upload",
                            {t!("local-import-file")}
                        }
                    }
                }
                div {
                    class: "flex items-center gap-4 mb-4 text-sm",
                    label {
                        class: "flex items-center gap-2",
                        input {
                            r#type: "checkbox",
                            checked: *cipher_xchacha.read(),
                            oninput: move |evt| cipher_xchacha.set(evt.checked()),
                        }
                        "XChaCha20-Poly1305"
                    }
                    span { class: "text-muted text-xs", {t!("local-cipher-desc")} }
                }

                h3 { class: "text-sm font-bold mb-2", {t!("local-protections-title")} }
                div {
                    class: "grid grid-cols-1 md:grid-cols-2 gap-4 mb-4",
                    div {
                        class: "p-3 rounded-lg border border-border bg-bg space-y-2",
                        p { class: "text-xs font-semibold text-accent", {t!("local-password-slot")} }
                        input {
                            class: "w-full p-2 text-sm bg-surface text-text rounded border border-border",
                            id: "local-slot-password",
                            r#type: "password",
                            placeholder: "{t!(\"password-placeholder\")}",
                            value: "{slot_password}",
                            oninput: move |evt| slot_password.set(evt.value()),
                        }
                        input {
                            class: "w-full p-2 text-sm bg-surface text-text rounded border border-border",
                            id: "local-slot-confirm",
                            r#type: "password",
                            placeholder: "{t!(\"account-confirm-placeholder\")}",
                            value: "{slot_password_confirm}",
                            oninput: move |evt| slot_password_confirm.set(evt.value()),
                        }
                        input {
                            class: "w-full p-2 text-sm bg-surface text-text rounded border border-border",
                            id: "local-slot-hint",
                            placeholder: "{t!(\"local-public-hint-placeholder\")}",
                            value: "{slot_public_hint}",
                            oninput: move |evt| slot_public_hint.set(evt.value()),
                        }
                        button {
                            class: "px-3 py-1.5 text-sm bg-accent text-bg font-semibold rounded",
                            id: "local-add-password-protection",
                            r#type: "button",
                            onclick: add_password_protection,
                            {t!("local-add-password-slot")}
                        }
                    }
                    div {
                        class: "p-3 rounded-lg border border-border bg-bg space-y-2",
                        p { class: "text-xs font-semibold text-accent", {t!("local-recipient-slot")} }
                        div {
                            class: "flex gap-2",
                            select {
                                class: "flex-1 p-2 text-sm bg-surface text-text rounded border border-border",
                                onchange: move |evt| {
                                    recipient_selected.set(evt.value().parse::<usize>().ok());
                                },
                                option { value: "", {t!("local-select-recipient")} }
                                for (index, recipient) in recipients_snapshot.iter().enumerate() {
                                    option { value: "{index}", "{recipient.name.as_deref().unwrap_or(\"recipient\")} · {recipient.kid_hex()}" }
                                }
                            }
                            button {
                                class: "px-3 py-1.5 text-xs bg-elevated rounded border border-border",
                                r#type: "button",
                                onclick: export_my_key,
                                {t!("local-export-my-key")}
                            }
                        }
                        div {
                            class: "relative",
                            input {
                                class: "hidden",
                                id: "recipient-key-upload",
                                r#type: "file",
                                accept: ".json,application/json",
                                onchange: import_recipient_key,
                            }
                            label {
                                class: "text-xs text-accent cursor-pointer",
                                "for": "recipient-key-upload",
                                {t!("local-import-recipient-key")}
                            }
                        }
                        label {
                            class: "flex items-center gap-2 text-xs",
                            input {
                                r#type: "checkbox",
                                checked: *recipient_use_password.read(),
                                oninput: move |evt| recipient_use_password.set(evt.checked()),
                            }
                            {t!("local-recipient-plus-password")}
                        }
                        if *recipient_use_password.read() {
                            input {
                                class: "w-full p-2 text-sm bg-surface text-text rounded border border-border",
                                r#type: "password",
                                placeholder: "{t!(\"local-recipient-password-placeholder\")}",
                                value: "{recipient_password}",
                                oninput: move |evt| recipient_password.set(evt.value()),
                            }
                            input {
                                class: "w-full p-2 text-sm bg-surface text-text rounded border border-border",
                                r#type: "password",
                                placeholder: "{t!(\"account-confirm-placeholder\")}",
                                value: "{recipient_password_confirm}",
                                oninput: move |evt| recipient_password_confirm.set(evt.value()),
                            }
                        }
                        input {
                            class: "w-full p-2 text-sm bg-surface text-text rounded border border-border",
                            placeholder: "{t!(\"local-public-hint-placeholder\")}",
                            value: "{recipient_public_hint}",
                            oninput: move |evt| recipient_public_hint.set(evt.value()),
                        }
                        input {
                            class: "w-full p-2 text-sm bg-surface text-text rounded border border-border",
                            placeholder: "{t!(\"local-private-hint-placeholder\")}",
                            value: "{recipient_private_hint}",
                            oninput: move |evt| recipient_private_hint.set(evt.value()),
                        }
                        button {
                            class: "px-3 py-1.5 text-sm bg-accent text-bg font-semibold rounded",
                            r#type: "button",
                            onclick: add_recipient_protection,
                            {t!("local-add-recipient-slot")}
                        }
                    }
                }
                if !pending_snapshot.is_empty() {
                    div {
                        class: "mb-4 space-y-1",
                        for (index, protection) in pending_snapshot.iter().enumerate() {
                            div {
                                key: "{index}-{protection.label()}",
                                class: "flex items-center justify-between gap-2 text-sm p-2 rounded bg-bg border border-border",
                                span { "{protection.label()}" }
                                button {
                                    class: "text-danger text-xs",
                                    r#type: "button",
                                    onclick: move |_| {
                                        pending_protections.write().remove(index);
                                    },
                                    {t!("local-remove-slot")}
                                }
                            }
                        }
                    }
                }
                button {
                    class: "px-5 py-2.5 bg-accent text-bg font-semibold rounded-lg disabled:opacity-50",
                    id: "local-create-capsule",
                    disabled: local_progress.read().is_some(),
                    onclick: create_capsule_action,
                    {t!("local-create-capsule")}
                }
                if let Some(progress) = local_progress.read().as_ref() {
                    div {
                        class: "mt-4 p-3 rounded-lg bg-bg border border-border",
                        role: "status",
                        div { class: "flex justify-between text-sm mb-2",
                            span { "{progress.status}" }
                            span { class: "text-accent font-mono", "{progress.progress:.0}%" }
                        }
                        div { class: "w-full h-2 bg-elevated rounded-full overflow-hidden",
                            div {
                                class: "h-full bg-accent transition-all",
                                style: "width: {progress.progress.clamp(0.0, 100.0)}%",
                            }
                        }
                    }
                }
                if !status_message.read().is_empty() {
                    p { class: "mt-3 text-sm text-success", "{status_message}" }
                }
            }

            div {
                class: "p-5 rounded-xl bg-surface border border-border",
                div { class: "flex items-center justify-between mb-3",
                    h2 { class: "text-xl font-semibold", {t!("local-stored-title")} }
                    button {
                        class: "px-3 py-1.5 text-sm bg-elevated rounded border border-border",
                        onclick: refresh,
                        {t!("account-inbox-refresh")}
                    }
                }
                if entries_snapshot.is_empty() {
                    p { class: "text-sm text-muted", {t!("local-stored-empty")} }
                } else {
                    div {
                        class: "space-y-2",
                        for entry in entries_snapshot.iter() {
                            div {
                                key: "{entry.id}",
                                id: "entry-{entry.id}",
                                class: "flex flex-wrap items-center justify-between gap-2 p-3 rounded-lg bg-bg border border-border",
                                div {
                                    class: "min-w-0",
                                    p { class: "text-sm font-mono break-all", "{entry.id}" }
                                    p { class: "text-xs text-muted", "{format_size(entry.size)} · .mitsu" }
                                }
                                div {
                                    class: "flex gap-2",
                                    button {
                                        class: "px-3 py-1.5 text-xs bg-accent text-bg font-semibold rounded",
                                        onclick: {
                                            let id = entry.id.clone();
                                            move |_| {
                                                open_id.set(Some(id.clone()));
                                                opened.set(None);
                                                open_error.set(None);
                                                private_hints.set(Vec::new());
                                            }
                                        },
                                        {t!("local-open")}
                                    }
                                    button {
                                        class: "px-3 py-1.5 text-xs bg-elevated rounded border border-border",
                                        onclick: {
                                            let id = entry.id.clone();
                                            move |_| {
                                                let id = id.clone();
                                                spawn(async move {
                                                    match LocalStorage::open().await {
                                                        Ok(storage) => {
                                                            if let Err(error) = export_local_capsule_by_id(&storage, &id).await {
                                                                popup_ctx.write().show_error(error);
                                                            }
                                                        }
                                                        Err(error) => popup_ctx.write().show_error(error),
                                                    }
                                                });
                                            }
                                        },
                                        {t!("local-export")}
                                    }
                                    button {
                                        class: "px-3 py-1.5 text-xs text-danger rounded border border-border",
                                        onclick: {
                                            let id = entry.id.clone();
                                            move |_| {
                                                let id = id.clone();
                                                spawn(async move {
                                                    match LocalStorage::open().await {
                                                        Ok(storage) => {
                                                            match storage.delete(&id).await {
                                                                Ok(()) => {
                                                                    refresh_storage(entries, storage_label, storage_error, storage_usage).await;
                                                                    popup_ctx.write().show_success("Capsule deleted");
                                                                }
                                                                Err(error) => popup_ctx.write().show_error(error),
                                                            }
                                                        }
                                                        Err(error) => popup_ctx.write().show_error(error),
                                                    }
                                                });
                                            }
                                        },
                                        {t!("local-delete")}
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if let Some(id) = open_id_snapshot {
                div {
                    class: "p-5 rounded-xl bg-surface border border-border",
                    h2 { class: "text-xl font-semibold mb-3", {t!("local-open-title")} }
                    p { class: "text-xs font-mono text-muted mb-3", "{id}" }
                    div {
                        class: "flex flex-col sm:flex-row gap-2 mb-2",
                        input {
                            class: "flex-1 p-3 bg-bg text-text rounded-lg border border-border",
                            id: "local-open-password",
                            r#type: "password",
                            placeholder: "{t!(\"local-open-password-placeholder\")}",
                            value: "{open_password}",
                            oninput: move |evt| open_password.set(evt.value()),
                        }
                        button {
                            class: "px-4 py-2 bg-accent text-bg font-semibold rounded-lg",
                            id: "local-open-capsule",
                            onclick: open_capsule_action,
                            {t!("local-open")}
                        }
                    }
                    p { class: "text-xs text-muted mb-2", {t!("local-open-help")} }
                    if let Some(error) = open_error.read().as_ref() {
                        p { class: "text-sm text-danger", "{error}" }
                    }
                }
            }

            if let Some(opened_capsule) = opened_snapshot {
                div {
                    class: "p-5 rounded-xl bg-surface border border-border space-y-5",
                    div {
                        class: "flex flex-wrap items-start justify-between gap-3",
                        div {
                            h2 { class: "text-xl font-semibold", {t!("local-browse-title")} }
                            p { class: "text-xs text-muted font-mono break-all", "{opened_capsule.id}" }
                            p { class: "text-xs text-muted mt-1",
                                "{opened_capsule.opened.manifest.files.len()} files · {format_size(opened_capsule.opened.manifest.total_uncompressed_size)} · {opened_capsule.opened.manifest.blocks.len()} blocks"
                            }
                        }
                        div { class: "flex gap-2",
                            button {
                                class: "px-3 py-1.5 text-xs bg-elevated rounded border border-border",
                                onclick: {
                                    let opened_capsule = opened_capsule.clone();
                                    move |_| {
                                        let opened_capsule = opened_capsule.clone();
                                        spawn(async move {
                                            if let Err(error) = export_local_capsule(&opened_capsule).await {
                                                popup_ctx.write().show_error(error);
                                            }
                                        });
                                    }
                                },
                                {t!("local-export")} " .mitsu"
                            }
                            button {
                                class: "px-3 py-1.5 text-xs bg-accent text-bg font-semibold rounded",
                                onclick: {
                                    let opened_capsule = opened_capsule.clone();
                                    move |_| {
                                        let opened_capsule = opened_capsule.clone();
                                        spawn(async move {
                                            match extract_local_tar(&opened_capsule).await {
                                                Ok(parts) => {
                                                    if let Err(error) = download_tar_parts(parts, &format!("capsule_{}.tar", opened_capsule.id)) {
                                                        popup_ctx.write().show_error(error);
                                                    }
                                                }
                                                Err(error) => popup_ctx.write().show_error(error),
                                            }
                                        });
                                    }
                                },
                                {t!("download-all")}
                            }
                        }
                    }
                    div {
                        class: "rounded-lg border border-border bg-bg divide-y divide-border",
                        {
                            let mut paths = BTreeSet::new();
                            for directory in &opened_capsule.opened.manifest.directories {
                                let mut current = String::new();
                                for component in directory.split('/') {
                                    if !current.is_empty() {
                                        current.push('/');
                                    }
                                    current.push_str(component);
                                    paths.insert((current.clone(), true, 0u64, String::new()));
                                }
                            }
                            for file in &opened_capsule.opened.manifest.files {
                                let components: Vec<&str> = file.path.split('/').collect();
                                let mut current = String::new();
                                for component in components.iter().take(components.len().saturating_sub(1)) {
                                    if !current.is_empty() {
                                        current.push('/');
                                    }
                                    current.push_str(component);
                                    paths.insert((current.clone(), true, 0u64, String::new()));
                                }
                                paths.insert((file.path.clone(), false, file.size, file.content_type.clone()));
                            }
                            rsx! {
                                for (path, is_dir, size, content_type) in paths {
                                    div {
                                        key: "{path}",
                                        class: "flex items-center justify-between gap-2 px-3 py-2 text-sm",
                                        span {
                                            class: if is_dir { "text-accent font-semibold" } else { "text-text" },
                                            if is_dir { "{path}/" } else { "{path}" }
                                        }
                                        if !is_dir {
                                            div { class: "flex items-center gap-3 shrink-0",
                                                span { class: "text-xs text-muted", "{format_size(size)}" }
                                                button {
                                                    class: "px-2 py-1 text-xs bg-accent text-bg font-semibold rounded",
                                                    onclick: {
                                                        let opened_capsule = opened_capsule.clone();
                                                        let path = path.clone();
                                                        let content_type = content_type.clone();
                                                        move |_| {
                                                            let opened_capsule = opened_capsule.clone();
                                                            let path = path.clone();
                                                            let content_type = content_type.clone();
                                                            spawn(async move {
                                                                match extract_local_file(&opened_capsule, &path).await {
                                                                    Ok(bytes) => {
                                                                        let filename = path.rsplit('/').next().unwrap_or(&path).to_string();
                                                                        if let Err(error) = download_file_bytes(bytes, &filename, &content_type) {
                                                                            popup_ctx.write().show_error(error);
                                                                        }
                                                                    }
                                                                    Err(error) => popup_ctx.write().show_error(error),
                                                                }
                                                            });
                                                        }
                                                    },
                                                    {t!("download-file")}
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    div {
                        class: "p-4 rounded-lg border border-border bg-bg space-y-3",
                        h3 { class: "text-lg font-semibold", {t!("local-keyring-title")} }
                        p { class: "text-xs text-muted", {t!("local-keyring-desc")} }
                        for info in opened_capsule.opened.keyring.slot_infos() {
                            div {
                                key: "{hex(&info.slot_id)}",
                                class: "flex flex-wrap items-start justify-between gap-2 p-2 rounded border border-border bg-surface text-sm",
                                div {
                                    p { class: "font-semibold", {scheme_label(info.scheme)} }
                                    p { class: "text-xs text-muted font-mono", "slot {hex(&info.slot_id)}" }
                                    if let Some(kid) = info.recipient_kid {
                                        p { class: "text-xs text-muted font-mono", "recipient {hex(&kid)}" }
                                    }
                                    if let Some(hint) = &info.public_hint {
                                        p { class: "text-xs", "public hint: {hint}" }
                                    }
                                    if let Some(value) = private_hints
                                        .read()
                                        .iter()
                                        .find(|(slot, _)| *slot == hex(&info.slot_id))
                                        .map(|(_, hint)| hint.clone())
                                    {
                                        p { class: "text-xs text-accent", "recipient-private hint: {value}" }
                                    } else if info.has_private_hint {
                                        p { class: "text-xs text-muted", "recipient-private hint: unlock the recipient account to reveal" }
                                    }
                                }
                                button {
                                    class: "px-2 py-1 text-xs text-danger rounded border border-border disabled:opacity-50",
                                    disabled: opened_capsule.opened.keyring.slot_count() <= 1,
                                    onclick: {
                                        let opened_capsule = opened_capsule.clone();
                                        move |_| {
                                            let opened_capsule = opened_capsule.clone();
                                            let slot_id = info.slot_id;
                                            spawn(async move {
                                                let storage = match LocalStorage::open().await {
                                                    Ok(storage) => storage,
                                                    Err(error) => {
                                                        popup_ctx.write().show_error(error);
                                                        return;
                                                    }
                                                };
                                                let mut keyring = opened_capsule.opened.keyring.clone();
                                                if let Err(error) = keyring.remove_slot(&opened_capsule.opened.content_key, slot_id) {
                                                    popup_ctx.write().show_error(error.to_string());
                                                    return;
                                                }
                                                match update_local_keyring(&storage, &opened_capsule, &keyring).await {
                                                    Ok(next) => {
                                                        opened.set(Some(next));
                                                        popup_ctx.write().show_success("Key slot removed");
                                                    }
                                                    Err(error) => popup_ctx.write().show_error(error),
                                                }
                                            });
                                        }
                                    },
                                    {t!("local-remove-slot")}
                                }
                            }
                        }
                        div {
                            class: "grid grid-cols-1 md:grid-cols-2 gap-3",
                            div {
                                class: "p-3 rounded border border-border bg-surface space-y-2",
                                p { class: "text-sm font-semibold", {t!("local-add-password-slot")} }
                                input {
                                    class: "w-full p-2 text-sm bg-bg text-text rounded border border-border",
                                    id: "local-new-password",
                                    r#type: "password",
                                    placeholder: "{t!(\"password-placeholder\")}",
                                    value: "{new_password}",
                                    oninput: move |evt| new_password.set(evt.value()),
                                }
                                input {
                                    class: "w-full p-2 text-sm bg-bg text-text rounded border border-border",
                                    id: "local-new-password-confirm",
                                    r#type: "password",
                                    placeholder: "{t!(\"account-confirm-placeholder\")}",
                                    value: "{new_password_confirm}",
                                    oninput: move |evt| new_password_confirm.set(evt.value()),
                                }
                                input {
                                    class: "w-full p-2 text-sm bg-bg text-text rounded border border-border",
                                    id: "local-new-password-hint",
                                    placeholder: "{t!(\"local-public-hint-placeholder\")}",
                                    value: "{new_password_hint}",
                                    oninput: move |evt| new_password_hint.set(evt.value()),
                                }
                                button {
                                    class: "px-3 py-1.5 text-xs bg-accent text-bg font-semibold rounded",
                                    id: "local-keyring-add-password",
                                    onclick: {
                                        let opened_capsule = opened_capsule.clone();
                                        move |_| {
                                            let opened_capsule = opened_capsule.clone();
                                            let password = new_password.read().clone();
                                            let confirm = new_password_confirm.read().clone();
                                            let hint = nonempty_hint(&new_password_hint.read());
                                            if password.is_empty() || password != confirm {
                                                popup_ctx.write().show_error("Passwords are empty or do not match");
                                                return;
                                            }
                                            spawn(async move {
                                                let storage = match LocalStorage::open().await {
                                                    Ok(storage) => storage,
                                                    Err(error) => {
                                                        popup_ctx.write().show_error(error);
                                                        return;
                                                    }
                                                };
                                                let mut keyring = opened_capsule.opened.keyring.clone();
                                                if let Err(error) = keyring.add_password_slot(&opened_capsule.opened.content_key, &password, hint) {
                                                    popup_ctx.write().show_error(error.to_string());
                                                    return;
                                                }
                                                match update_local_keyring(&storage, &opened_capsule, &keyring).await {
                                                    Ok(next) => {
                                                        new_password.set(String::new());
                                                        new_password_confirm.set(String::new());
                                                        new_password_hint.set(String::new());
                                                        opened.set(Some(next));
                                                        popup_ctx.write().show_success("Password key slot added");
                                                    }
                                                    Err(error) => popup_ctx.write().show_error(error),
                                                }
                                            });
                                        }
                                    },
                                    {t!("local-add-password-slot")}
                                }
                            }
                            div {
                                class: "p-3 rounded border border-border bg-surface space-y-2",
                                p { class: "text-sm font-semibold", {t!("local-add-recipient-slot")} }
                                select {
                                    class: "w-full p-2 text-sm bg-bg text-text rounded border border-border",
                                    onchange: move |evt| {
                                        mgmt_recipient_selected.set(evt.value().parse::<usize>().ok());
                                    },
                                    option { value: "", {t!("local-select-recipient")} }
                                    for (index, recipient) in recipients_snapshot.iter().enumerate() {
                                        option { value: "{index}", "{recipient.name.as_deref().unwrap_or(\"recipient\")} · {recipient.kid_hex()}" }
                                    }
                                }
                                label {
                                    class: "flex items-center gap-2 text-xs",
                                    input {
                                        r#type: "checkbox",
                                        checked: *mgmt_recipient_use_password.read(),
                                        oninput: move |evt| mgmt_recipient_use_password.set(evt.checked()),
                                    }
                                    {t!("local-recipient-plus-password")}
                                }
                                if *mgmt_recipient_use_password.read() {
                                    input {
                                        class: "w-full p-2 text-sm bg-bg text-text rounded border border-border",
                                        r#type: "password",
                                        placeholder: "{t!(\"local-recipient-password-placeholder\")}",
                                        value: "{mgmt_recipient_password}",
                                        oninput: move |evt| mgmt_recipient_password.set(evt.value()),
                                    }
                                }
                                input {
                                    class: "w-full p-2 text-sm bg-bg text-text rounded border border-border",
                                    placeholder: "{t!(\"local-public-hint-placeholder\")}",
                                    value: "{mgmt_recipient_public_hint}",
                                    oninput: move |evt| mgmt_recipient_public_hint.set(evt.value()),
                                }
                                input {
                                    class: "w-full p-2 text-sm bg-bg text-text rounded border border-border",
                                    placeholder: "{t!(\"local-private-hint-placeholder\")}",
                                    value: "{mgmt_recipient_private_hint}",
                                    oninput: move |evt| mgmt_recipient_private_hint.set(evt.value()),
                                }
                                button {
                                    class: "px-3 py-1.5 text-xs bg-accent text-bg font-semibold rounded",
                                    onclick: {
                                        let opened_capsule = opened_capsule.clone();
                                        move |_| {
                                            let opened_capsule = opened_capsule.clone();
                                            let Some(index) = *mgmt_recipient_selected.read() else {
                                                popup_ctx.write().show_error("Select an imported recipient public key first");
                                                return;
                                            };
                                            let Some(recipient) = recipients.read().get(index).cloned() else {
                                                popup_ctx.write().show_error("Select an imported recipient public key first");
                                                return;
                                            };
                                            let use_password = *mgmt_recipient_use_password.read();
                                            let password = mgmt_recipient_password.read().clone();
                                            if use_password && password.is_empty() {
                                                popup_ctx.write().show_error(t!("error-password-empty"));
                                                return;
                                            }
                                            let public_hint = nonempty_hint(&mgmt_recipient_public_hint.read());
                                            let private_hint = nonempty_hint(&mgmt_recipient_private_hint.read());
                                            spawn(async move {
                                                let storage = match LocalStorage::open().await {
                                                    Ok(storage) => storage,
                                                    Err(error) => {
                                                        popup_ctx.write().show_error(error);
                                                        return;
                                                    }
                                                };
                                                let mut keyring = opened_capsule.opened.keyring.clone();
                                                let result = if use_password {
                                                    keyring.add_recipient_password_slot(
                                                        &opened_capsule.opened.content_key,
                                                        &recipient,
                                                        &password,
                                                        public_hint,
                                                        private_hint,
                                                    )
                                                } else {
                                                    keyring.add_recipient_slot(
                                                        &opened_capsule.opened.content_key,
                                                        &recipient,
                                                        public_hint,
                                                        private_hint,
                                                    )
                                                };
                                                if let Err(error) = result {
                                                    popup_ctx.write().show_error(error.to_string());
                                                    return;
                                                }
                                                match update_local_keyring(&storage, &opened_capsule, &keyring).await {
                                                    Ok(next) => {
                                                        mgmt_recipient_password.set(String::new());
                                                        mgmt_recipient_public_hint.set(String::new());
                                                        mgmt_recipient_private_hint.set(String::new());
                                                        mgmt_recipient_use_password.set(false);
                                                        opened.set(Some(next));
                                                        popup_ctx.write().show_success("Recipient key slot added");
                                                    }
                                                    Err(error) => popup_ctx.write().show_error(error),
                                                }
                                            });
                                        }
                                    },
                                    {t!("local-add-recipient-slot")}
                                }
                            }
                            div {
                                class: "p-3 rounded border border-border bg-surface space-y-2 md:col-span-2",
                                p { class: "text-sm font-semibold", {t!("local-rewrap-password")} }
                                select {
                                    class: "w-full p-2 text-sm bg-bg text-text rounded border border-border",
                                    onchange: move |evt| rewrap_target.set(evt.value()),
                                    option { value: "", {t!("local-select-password-slot")} }
                                    for info in opened_capsule.opened.keyring.slot_infos() {
                                        if info.scheme == SLOT_SCHEME_PASSWORD {
                                            option { value: "{hex(&info.slot_id)}", "slot {hex(&info.slot_id)}" }
                                        }
                                    }
                                }
                                div { class: "grid grid-cols-1 sm:grid-cols-3 gap-2",
                                    input {
                                        class: "p-2 text-sm bg-bg text-text rounded border border-border",
                                        r#type: "password",
                                        placeholder: "{t!(\"local-new-password-placeholder\")}",
                                        value: "{rewrap_password}",
                                        oninput: move |evt| rewrap_password.set(evt.value()),
                                    }
                                    input {
                                        class: "p-2 text-sm bg-bg text-text rounded border border-border",
                                        r#type: "password",
                                        placeholder: "{t!(\"account-confirm-placeholder\")}",
                                        value: "{rewrap_password_confirm}",
                                        oninput: move |evt| rewrap_password_confirm.set(evt.value()),
                                    }
                                    input {
                                        class: "p-2 text-sm bg-bg text-text rounded border border-border",
                                        placeholder: "{t!(\"local-public-hint-placeholder\")}",
                                        value: "{rewrap_hint}",
                                        oninput: move |evt| rewrap_hint.set(evt.value()),
                                    }
                                }
                                button {
                                    class: "px-3 py-1.5 text-xs bg-accent text-bg font-semibold rounded",
                                    onclick: {
                                        let opened_capsule = opened_capsule.clone();
                                        move |_| {
                                            let opened_capsule = opened_capsule.clone();
                                            let target = rewrap_target.read().clone();
                                            let password = rewrap_password.read().clone();
                                            let confirm = rewrap_password_confirm.read().clone();
                                            let hint = nonempty_hint(&rewrap_hint.read());
                                            let Some(slot_id) = parse_slot_id(&target) else {
                                                popup_ctx.write().show_error("Select a password slot to rewrap");
                                                return;
                                            };
                                            if password.is_empty() || password != confirm {
                                                popup_ctx.write().show_error("Passwords are empty or do not match");
                                                return;
                                            }
                                            spawn(async move {
                                                let storage = match LocalStorage::open().await {
                                                    Ok(storage) => storage,
                                                    Err(error) => {
                                                        popup_ctx.write().show_error(error);
                                                        return;
                                                    }
                                                };
                                                let mut keyring = opened_capsule.opened.keyring.clone();
                                                if let Err(error) = keyring.rewrap_password_slot(&opened_capsule.opened.content_key, slot_id, &password, hint) {
                                                    popup_ctx.write().show_error(error.to_string());
                                                    return;
                                                }
                                                match update_local_keyring(&storage, &opened_capsule, &keyring).await {
                                                    Ok(next) => {
                                                        rewrap_password.set(String::new());
                                                        rewrap_password_confirm.set(String::new());
                                                        rewrap_hint.set(String::new());
                                                        opened.set(Some(next));
                                                        popup_ctx.write().show_success("Password slot rewrapped");
                                                    }
                                                    Err(error) => popup_ctx.write().show_error(error),
                                                }
                                            });
                                        }
                                    },
                                    {t!("local-rewrap-password")}
                                }
                            }
                            div {
                                class: "p-3 rounded border border-border bg-surface space-y-2 md:col-span-2",
                                p { class: "text-sm font-semibold", {t!("local-online-export-title")} }
                                p { class: "text-xs text-muted", {t!("local-online-export-desc")} }
                                input {
                                    class: "w-full p-2 text-sm bg-bg text-text rounded border border-border",
                                    r#type: "password",
                                    placeholder: "{t!(\"local-delivery-password-placeholder\")}",
                                    value: "{online_delivery_password}",
                                    oninput: move |evt| online_delivery_password.set(evt.value()),
                                }
                                div { class: "grid grid-cols-2 gap-2",
                                    input {
                                        class: "p-2 text-sm bg-bg text-text rounded border border-border",
                                        r#type: "number",
                                        placeholder: "TTL seconds",
                                        value: "{online_ttl}",
                                        oninput: move |evt| online_ttl.set(evt.value()),
                                    }
                                    input {
                                        class: "p-2 text-sm bg-bg text-text rounded border border-border",
                                        r#type: "number",
                                        placeholder: "Try count",
                                        value: "{online_tries}",
                                        oninput: move |evt| online_tries.set(evt.value()),
                                    }
                                }
                                button {
                                    class: "px-3 py-1.5 text-xs bg-accent text-bg font-semibold rounded disabled:opacity-60",
                                    id: "local-export-online",
                                    disabled: *online_busy.read(),
                                    onclick: {
                                        let opened_capsule = opened_capsule.clone();
                                        move |_| {
                                            let opened_capsule = opened_capsule.clone();
                                            let password = online_delivery_password.read().clone();
                                            let ttl = online_ttl.read().parse::<u32>().ok();
                                            let try_count = online_tries.read().parse::<u32>().ok();
                                            if password.is_empty() {
                                                popup_ctx.write().show_error(t!("error-password-empty"));
                                                return;
                                            }
                                            let (Some(ttl), Some(try_count)) = (ttl, try_count) else {
                                                popup_ctx.write().show_error("Enter valid TTL and try count");
                                                return;
                                            };
                                            spawn(async move {
                                                online_busy.set(true);
                                                online_progress.set(Some(LocalProgress {
                                                    status: "Preparing online delivery...".to_string(),
                                                    progress: 0.0,
                                                }));
                                                match export_to_online(
                                                    &opened_capsule,
                                                    password,
                                                    ttl,
                                                    try_count,
                                                    |status, progress| {
                                                        online_progress.set(Some(LocalProgress {
                                                            status,
                                                            progress,
                                                        }));
                                                    },
                                                )
                                                .await
                                                {
                                                    Ok(id) => {
                                                        online_delivery_password.set(String::new());
                                                        online_paste_id.set(id.clone());
                                                        popup_ctx.write().show_success(format!("Exported capsule as paste {id}"));
                                                    }
                                                    Err(error) => popup_ctx.write().show_error(error),
                                                }
                                                online_progress.set(None);
                                                online_busy.set(false);
                                            });
                                        }
                                    },
                                    if *online_busy.read() { "Exporting..." } else { {t!("local-export-online")} }
                                }
                                if let Some(progress) = online_progress.read().as_ref() {
                                    div {
                                        class: "p-3 rounded border border-border bg-bg",
                                        role: "status",
                                        div { class: "flex justify-between gap-2 text-xs mb-2",
                                            span { class: "break-words", "{progress.status}" }
                                            span { class: "text-accent font-mono shrink-0", "{progress.progress:.0}%" }
                                        }
                                        div { class: "w-full h-2 bg-elevated rounded-full overflow-hidden",
                                            div {
                                                class: "h-full bg-accent transition-all",
                                                style: "width: {progress.progress.clamp(0.0, 100.0)}%",
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            div {
                class: "p-5 rounded-xl bg-surface border border-border space-y-3",
                h2 { class: "text-xl font-semibold", {t!("local-online-import-title")} }
                p { class: "text-xs text-muted", {t!("local-online-import-desc")} }
                div { class: "grid grid-cols-1 sm:grid-cols-2 gap-2",
                    input {
                        class: "p-2.5 text-sm bg-bg text-text rounded border border-border",
                        id: "local-online-import-id",
                        placeholder: "Paste ID",
                        value: "{online_paste_id}",
                        oninput: move |evt| online_paste_id.set(evt.value()),
                    }
                    input {
                        class: "p-2.5 text-sm bg-bg text-text rounded border border-border",
                        id: "local-online-import-password",
                        r#type: "password",
                        placeholder: "{t!(\"decrypt-password-placeholder\")}",
                        value: "{online_paste_password}",
                        oninput: move |evt| online_paste_password.set(evt.value()),
                    }
                }
                button {
                    class: "px-3 py-1.5 text-xs bg-accent text-bg font-semibold rounded disabled:opacity-60",
                    id: "local-import-online",
                    disabled: *online_busy.read(),
                    onclick: move |_| {
                        let id = online_paste_id.read().trim().to_string();
                        let password = online_paste_password.read().clone();
                        if id.is_empty() || password.is_empty() {
                            popup_ctx.write().show_error("Enter the online paste ID and password");
                            return;
                        }
                        spawn(async move {
                            online_busy.set(true);
                            match import_from_online(&id, &password).await {
                                Ok(stored_id) => {
                                    online_paste_password.set(String::new());
                                    status_message.set(format!("Imported online paste {id} as local capsule {stored_id}"));
                                    popup_ctx.write().show_success("Online paste imported into local storage");
                                    refresh_storage(entries, storage_label, storage_error, storage_usage).await;
                                }
                                Err(error) => popup_ctx.write().show_error(error),
                            }
                            online_busy.set(false);
                        });
                    },
                    if *online_busy.read() { "Working..." } else { {t!("local-import-online")} }
                }
            }
        }
    }
}
