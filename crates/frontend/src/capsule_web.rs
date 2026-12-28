//! Browser-side local capsule storage, creation, opening, extraction, and
//! keyring updates. All local operations work without the Mitsuzo server.
//!
//! Storage is split into two encrypted files per capsule:
//! - `<content_id>.meta`: container prefix (header, public envelope, and
//!   encrypted metadata);
//! - `<content_id>.payload`: content ciphertext + final commitment.
//!
//! Splitting prefix and payload lets keyring changes rewrite only the small
//! authenticated prefix without touching or re-encrypting the payload.

use crate::bundle_web::{
    BundleInput, PreparedBundle, TarStream, build_compressed_block, prepare_bundle_with_progress,
};
use crate::utils::sleep_ms;
use mitsuzo_bundle::{ArchiveExtractor, BundleKind, BundlePlan, ExtractedChunk};
use mitsuzo_capsule::CAPSULE_EXTENSION;
use mitsuzo_capsule::{
    CAPSULE_HEADER_LEN, CapsuleDescriptor, CapsuleHeader, CredentialSet, Keyring, OpenedCapsule,
    ParsedCapsulePrefix, ProtectionSpec, build_keyring, descriptor_hash, encode_prefix,
    open_prefix_with_commitment, parse_prefix, random_content_id,
    seal_capsule_commitment_for_content,
};
use mitsuzo_core::{
    ContentCipherKind, ContentStreamDecoder, ContentStreamEncoder, encrypt_metadata,
    generate_content_key, get_ciphertext_size,
};
use mitsuzo_types::{CAPSULE_COMMITMENT_RECORD_LEN, CipherSuite, MAX_PASTE_SIZE};
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use web_sys::{Blob, BlobPropertyBag, Response};

const OPFS_DIR: &str = "mitsuzo-local-capsules-v1";
const CACHE_NAME: &str = "mitsuzo-local-capsules-v1";
const CACHE_PREFIX: &str = "/__mitsuzo_local_capsule__/";
const CHUNK_READ: usize = 256 * 1024;
const MAX_CAPSULE_SIZE: u64 = MAX_PASTE_SIZE as u64 + 4 * 1024 * 1024;

fn js_error(value: &JsValue) -> String {
    if let Ok(message) = js_sys::Reflect::get(value, &JsValue::from_str("message"))
        && let Some(message) = message.as_string()
    {
        return message;
    }
    if let Some(text) = value.as_string() {
        return text;
    }
    format!("{value:?}")
}

async fn await_js(value: JsValue) -> Result<JsValue, String> {
    let promise = js_sys::Promise::resolve(&value);
    JsFuture::from(promise)
        .await
        .map_err(|error| js_error(&error))
}

fn global() -> Result<JsValue, String> {
    let global = js_sys::global();
    if global.is_undefined() || global.is_null() {
        return Err("browser global object is unavailable".to_string());
    }
    Ok(global.into())
}

fn get_property(object: &JsValue, name: &str) -> Result<JsValue, String> {
    js_sys::Reflect::get(object, &JsValue::from_str(name)).map_err(|error| js_error(&error))
}

fn get_method(object: &JsValue, name: &str) -> Result<js_sys::Function, String> {
    let value = get_property(object, name)?;
    value
        .dyn_into::<js_sys::Function>()
        .map_err(|_| format!("browser method {name} is unavailable"))
}

fn set_property(object: &JsValue, name: &str, value: &JsValue) -> Result<(), String> {
    js_sys::Reflect::set(object, &JsValue::from_str(name), value)
        .map(|_| ())
        .map_err(|error| js_error(&error))
}

fn options_object(entries: &[(&str, JsValue)]) -> Result<JsValue, String> {
    let object = js_sys::Object::new();
    for (key, value) in entries {
        set_property(&object, key, value)?;
    }
    Ok(object.into())
}

fn owned_uint8_array(bytes: &[u8]) -> js_sys::Uint8Array {
    let array = js_sys::Uint8Array::new_with_length(bytes.len() as u32);
    array.copy_from(bytes);
    array
}

fn uint8_array_to_vec(value: &JsValue) -> Result<Vec<u8>, String> {
    let array = js_sys::Uint8Array::new(value);
    Ok(array.to_vec())
}

async fn blob_to_bytes(blob: &Blob) -> Result<Vec<u8>, String> {
    let buffer = await_js(blob.array_buffer().into()).await?;
    uint8_array_to_vec(&buffer)
}

fn value_as_blob(value: JsValue) -> Result<Blob, String> {
    value
        .dyn_into::<Blob>()
        .map_err(|_| "browser did not return a Blob".to_string())
}

fn make_blob(parts: &[Vec<u8>], content_type: &str) -> Result<Blob, String> {
    let array = js_sys::Array::new();
    for part in parts {
        array.push(&owned_uint8_array(part).into());
    }
    let options = BlobPropertyBag::new();
    options.set_type(content_type);
    Blob::new_with_u8_array_sequence_and_options(&array, &options).map_err(|error| js_error(&error))
}

fn make_response(blob: &Blob) -> Result<Response, String> {
    Response::new_with_opt_blob(Some(blob)).map_err(|error| js_error(&error))
}

fn cache_url(id: &str, suffix: &str) -> String {
    format!("{CACHE_PREFIX}{id}.{suffix}")
}

fn id_from_cache_url(url: &str) -> Option<String> {
    let path = url.rsplit('/').next()?;
    let id = path.strip_suffix(".meta")?;
    if id.len() == 32 && id.chars().all(|character| character.is_ascii_hexdigit()) {
        Some(id.to_string())
    } else {
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalStorageKind {
    Opfs,
    CacheFallback,
}

impl LocalStorageKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Opfs => "OPFS",
            Self::CacheFallback => "Cache Storage fallback",
        }
    }
}

#[derive(Clone)]
pub struct LocalStorage {
    kind: LocalStorageKind,
    root: JsValue,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalCapsuleEntry {
    pub id: String,
    pub size: u64,
}

fn quota_friendly_error(message: String) -> String {
    let lower = message.to_ascii_lowercase();
    if lower.contains("quota") {
        format!(
            "Local storage quota exceeded. Delete old capsules or export them first. ({message})"
        )
    } else {
        message
    }
}

impl LocalStorage {
    pub async fn open() -> Result<Self, String> {
        if let Ok(root) = Self::open_opfs().await {
            return Ok(Self {
                kind: LocalStorageKind::Opfs,
                root,
            });
        }
        let root = Self::open_cache().await?;
        Ok(Self {
            kind: LocalStorageKind::CacheFallback,
            root,
        })
    }

    async fn open_opfs() -> Result<JsValue, String> {
        let global = global()?;
        let navigator = get_property(&global, "navigator")?;
        let storage = get_property(&navigator, "storage")?;
        let get_directory = get_method(&storage, "getDirectory")?;
        let root = await_js(
            get_directory
                .call0(&storage)
                .map_err(|error| js_error(&error))?,
        )
        .await?;
        let get_directory_handle = get_method(&root, "getDirectoryHandle")?;
        let options = options_object(&[("create", JsValue::TRUE)])?;
        let directory = await_js(
            get_directory_handle
                .call2(&root, &JsValue::from_str(OPFS_DIR), &options)
                .map_err(|error| js_error(&error))?,
        )
        .await?;
        Ok(directory)
    }

    async fn open_cache() -> Result<JsValue, String> {
        let global = global()?;
        let caches = get_property(&global, "caches")?;
        let open = get_method(&caches, "open")?;
        await_js(
            open.call1(&caches, &JsValue::from_str(CACHE_NAME))
                .map_err(|error| js_error(&error))?,
        )
        .await
    }

    pub fn kind(&self) -> LocalStorageKind {
        self.kind
    }

    async fn opfs_get_file(&self, name: &str) -> Result<JsValue, String> {
        let method = get_method(&self.root, "getFileHandle")?;
        let options = options_object(&[("create", JsValue::FALSE)])?;
        await_js(
            method
                .call2(&self.root, &JsValue::from_str(name), &options)
                .map_err(|error| js_error(&error))?,
        )
        .await
    }

    async fn opfs_remove(&self, name: &str, missing_ok: bool) -> Result<(), String> {
        let method = get_method(&self.root, "removeEntry")?;
        let options = options_object(&[("recursive", JsValue::FALSE)])?;
        match method
            .call2(&self.root, &JsValue::from_str(name), &options)
            .map_err(|error| js_error(&error))
        {
            Ok(promise) => match await_js(promise).await {
                Ok(_) => Ok(()),
                Err(error) if missing_ok && error.to_ascii_lowercase().contains("not found") => {
                    Ok(())
                }
                Err(error) => Err(error),
            },
            Err(error) if missing_ok && error.to_ascii_lowercase().contains("not found") => Ok(()),
            Err(error) => Err(error),
        }
    }

    async fn opfs_read_file(&self, name: &str) -> Result<Blob, String> {
        let handle = self.opfs_get_file(name).await?;
        let get_file = get_method(&handle, "getFile")?;
        let file = await_js(get_file.call0(&handle).map_err(|error| js_error(&error))?).await?;
        value_as_blob(file)
    }

    async fn opfs_write_file(&self, name: &str, bytes: &[u8]) -> Result<(), String> {
        let method = get_method(&self.root, "getFileHandle")?;
        let options = options_object(&[("create", JsValue::TRUE)])?;
        let handle = await_js(
            method
                .call2(&self.root, &JsValue::from_str(name), &options)
                .map_err(|error| js_error(&error))?,
        )
        .await?;
        let create_writable = get_method(&handle, "createWritable")?;
        let writer = await_js(
            create_writable
                .call0(&handle)
                .map_err(|error| js_error(&error))?,
        )
        .await?;
        let write = get_method(&writer, "write")?;
        await_js(
            write
                .call1(&writer, &owned_uint8_array(bytes).into())
                .map_err(|error| js_error(&error))?,
        )
        .await?;
        let close = get_method(&writer, "close")?;
        await_js(close.call0(&writer).map_err(|error| js_error(&error))?).await?;
        Ok(())
    }

    async fn cache_match(&self, url: &str) -> Result<Option<Blob>, String> {
        let method = get_method(&self.root, "match")?;
        let response = await_js(
            method
                .call1(&self.root, &JsValue::from_str(url))
                .map_err(|error| js_error(&error))?,
        )
        .await?;
        if response.is_undefined() || response.is_null() {
            return Ok(None);
        }
        let blob_method = get_method(&response, "blob")?;
        let blob = await_js(
            blob_method
                .call0(&response)
                .map_err(|error| js_error(&error))?,
        )
        .await?;
        Ok(Some(value_as_blob(blob)?))
    }

    async fn cache_put_blob(&self, url: &str, blob: &Blob) -> Result<(), String> {
        let response = make_response(blob)?;
        let method = get_method(&self.root, "put")?;
        await_js(
            method
                .call2(
                    &self.root,
                    &JsValue::from_str(url),
                    &JsValue::from(response),
                )
                .map_err(|error| quota_friendly_error(js_error(&error)))?,
        )
        .await?;
        Ok(())
    }

    async fn cache_delete(&self, url: &str) -> Result<(), String> {
        let method = get_method(&self.root, "delete")?;
        await_js(
            method
                .call1(&self.root, &JsValue::from_str(url))
                .map_err(|error| js_error(&error))?,
        )
        .await?;
        Ok(())
    }

    async fn cache_keys(&self) -> Result<Vec<String>, String> {
        let method = get_method(&self.root, "keys")?;
        let array = await_js(method.call0(&self.root).map_err(|error| js_error(&error))?).await?;
        let array = js_sys::Array::from(&array);
        let mut ids = Vec::new();
        for index in 0..array.length() {
            let request = array.get(index);
            let url = get_property(&request, "url")
                .ok()
                .and_then(|value| value.as_string())
                .unwrap_or_default();
            if let Some(id) = id_from_cache_url(&url)
                && !ids.contains(&id)
            {
                ids.push(id);
            }
        }
        Ok(ids)
    }

    async fn opfs_list_ids(&self) -> Result<Vec<String>, String> {
        let entries = get_method(&self.root, "entries")?;
        let iterator = entries
            .call0(&self.root)
            .map_err(|error| js_error(&error))?;
        let next = get_method(&iterator, "next")?;
        let mut ids = Vec::new();
        loop {
            let step = await_js(next.call0(&iterator).map_err(|error| js_error(&error))?).await?;
            let done = get_property(&step, "done")?.as_bool().unwrap_or(false);
            if done {
                break;
            }
            let value = get_property(&step, "value")?;
            let name = js_sys::Reflect::get(&value, &0u32.into())
                .ok()
                .and_then(|value| value.as_string())
                .unwrap_or_default();
            if let Some(id) = name.strip_suffix(".meta")
                && id.len() == 32
                && id.chars().all(|character| character.is_ascii_hexdigit())
            {
                ids.push(id.to_string());
            }
        }
        Ok(ids)
    }

    pub async fn list(&self) -> Result<Vec<LocalCapsuleEntry>, String> {
        let ids = match self.kind {
            LocalStorageKind::Opfs => self.opfs_list_ids().await?,
            LocalStorageKind::CacheFallback => self.cache_keys().await?,
        };
        let mut entries = Vec::new();
        for id in ids {
            let meta = match self.read_meta(&id).await {
                Ok(meta) => meta,
                Err(_) => continue,
            };
            let header = match CapsuleHeader::decode(&meta) {
                Ok(header) => header,
                Err(_) => continue,
            };
            let total = header.total_file_length().unwrap_or(0);
            let prefix_len = header.prefix_length().unwrap_or(0) as u64;
            entries.push(LocalCapsuleEntry {
                id,
                size: total.saturating_sub(prefix_len),
            });
        }
        entries.sort_by(|left, right| left.id.cmp(&right.id));
        Ok(entries)
    }

    pub async fn read_meta(&self, id: &str) -> Result<Vec<u8>, String> {
        match self.kind {
            LocalStorageKind::Opfs => {
                let blob = self.opfs_read_file(&format!("{id}.meta")).await?;
                blob_to_bytes(&blob).await
            }
            LocalStorageKind::CacheFallback => {
                let blob = self
                    .cache_match(&cache_url(id, "meta"))
                    .await?
                    .ok_or_else(|| "Local capsule not found".to_string())?;
                blob_to_bytes(&blob).await
            }
        }
    }

    pub async fn write_meta(&self, id: &str, bytes: &[u8]) -> Result<(), String> {
        match self.kind {
            LocalStorageKind::Opfs => self
                .opfs_write_file(&format!("{id}.meta"), bytes)
                .await
                .map_err(quota_friendly_error),
            LocalStorageKind::CacheFallback => {
                let blob = make_blob(&[bytes.to_vec()], "application/octet-stream")?;
                self.cache_put_blob(&cache_url(id, "meta"), &blob).await
            }
        }
    }

    pub async fn open_payload_writer(&self, id: &str) -> Result<LocalPayloadWriter, String> {
        match self.kind {
            LocalStorageKind::Opfs => {
                let method = get_method(&self.root, "getFileHandle")?;
                let options = options_object(&[("create", JsValue::TRUE)])?;
                let handle = await_js(
                    method
                        .call2(
                            &self.root,
                            &JsValue::from_str(&format!("{id}.payload")),
                            &options,
                        )
                        .map_err(|error| js_error(&error))?,
                )
                .await?;
                let create_writable = get_method(&handle, "createWritable")?;
                let writer = await_js(
                    create_writable
                        .call0(&handle)
                        .map_err(|error| quota_friendly_error(js_error(&error)))?,
                )
                .await?;
                Ok(LocalPayloadWriter {
                    id: id.to_string(),
                    storage: self.clone(),
                    writer: Some(writer),
                    buffer: Vec::new(),
                    finished: false,
                })
            }
            LocalStorageKind::CacheFallback => Ok(LocalPayloadWriter {
                id: id.to_string(),
                storage: self.clone(),
                writer: None,
                buffer: Vec::new(),
                finished: false,
            }),
        }
    }

    pub async fn open_payload_reader(&self, id: &str) -> Result<LocalPayloadReader, String> {
        match self.kind {
            LocalStorageKind::Opfs => {
                let blob = self.opfs_read_file(&format!("{id}.payload")).await?;
                Ok(LocalPayloadReader {
                    storage: self.clone(),
                    blob,
                })
            }
            LocalStorageKind::CacheFallback => {
                let blob = self
                    .cache_match(&cache_url(id, "payload"))
                    .await?
                    .ok_or_else(|| "Local capsule payload not found".to_string())?;
                Ok(LocalPayloadReader {
                    storage: self.clone(),
                    blob,
                })
            }
        }
    }

    pub async fn delete(&self, id: &str) -> Result<(), String> {
        match self.kind {
            LocalStorageKind::Opfs => {
                self.opfs_remove(&format!("{id}.meta"), true).await?;
                self.opfs_remove(&format!("{id}.payload"), true).await?;
                Ok(())
            }
            LocalStorageKind::CacheFallback => {
                self.cache_delete(&cache_url(id, "meta")).await?;
                self.cache_delete(&cache_url(id, "payload")).await?;
                Ok(())
            }
        }
    }

    pub async fn remove_meta(&self, id: &str) -> Result<(), String> {
        match self.kind {
            LocalStorageKind::Opfs => self.opfs_remove(&format!("{id}.meta"), true).await,
            LocalStorageKind::CacheFallback => self.cache_delete(&cache_url(id, "meta")).await,
        }
    }

    pub async fn remove_payload(&self, id: &str) -> Result<(), String> {
        match self.kind {
            LocalStorageKind::Opfs => self.opfs_remove(&format!("{id}.payload"), true).await,
            LocalStorageKind::CacheFallback => self.cache_delete(&cache_url(id, "payload")).await,
        }
    }

    pub async fn estimate() -> Result<(u64, u64), String> {
        let global = global()?;
        let navigator = get_property(&global, "navigator")?;
        let storage = get_property(&navigator, "storage")?;
        let estimate = get_method(&storage, "estimate")?;
        let result = await_js(estimate.call0(&storage).map_err(|error| js_error(&error))?).await?;
        let usage = get_property(&result, "usage")
            .ok()
            .and_then(|value| value.as_f64())
            .unwrap_or(0.0) as u64;
        let quota = get_property(&result, "quota")
            .ok()
            .and_then(|value| value.as_f64())
            .unwrap_or(0.0) as u64;
        Ok((usage, quota))
    }
}

pub struct LocalPayloadWriter {
    id: String,
    storage: LocalStorage,
    writer: Option<JsValue>,
    buffer: Vec<u8>,
    finished: bool,
}

impl LocalPayloadWriter {
    pub async fn write(&mut self, bytes: &[u8]) -> Result<(), String> {
        if self.finished {
            return Err("payload writer is already finished".to_string());
        }
        if let Some(writer) = &self.writer {
            let array = owned_uint8_array(bytes);
            let write = get_method(writer, "write")?;
            await_js(
                write
                    .call1(writer, &array.into())
                    .map_err(|error| quota_friendly_error(js_error(&error)))?,
            )
            .await?;
        } else {
            if self.buffer.len().saturating_add(bytes.len()) as u64 > MAX_CAPSULE_SIZE {
                return Err("Capsule is too large for local storage".to_string());
            }
            self.buffer.extend_from_slice(bytes);
        }
        Ok(())
    }

    pub async fn finish(mut self) -> Result<(), String> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        if let Some(writer) = self.writer.take() {
            let close = get_method(&writer, "close")?;
            match await_js(close.call0(&writer).map_err(|error| js_error(&error))?).await {
                Ok(_) => Ok(()),
                Err(error) => {
                    let _ = self.storage.remove_payload(&self.id).await;
                    Err(quota_friendly_error(error))
                }
            }
        } else {
            let blob = make_blob(
                std::slice::from_ref(&self.buffer),
                "application/octet-stream",
            )?;
            self.buffer.clear();
            self.storage
                .cache_put_blob(&cache_url(&self.id, "payload"), &blob)
                .await
        }
    }

    pub async fn abort(mut self) {
        self.finished = true;
        if let Some(writer) = self.writer.take()
            && let Ok(abort) = get_method(&writer, "abort")
            && let Ok(promise) = abort.call0(&writer)
        {
            let _ = await_js(promise).await;
        }
        self.buffer.clear();
        let _ = self.storage.remove_payload(&self.id).await;
    }
}

#[derive(Clone)]
pub struct LocalPayloadReader {
    #[allow(dead_code)]
    storage: LocalStorage,
    blob: Blob,
}

impl LocalPayloadReader {
    pub fn size(&self) -> u64 {
        self.blob.size() as u64
    }

    pub async fn read_range(&self, offset: u64, length: usize) -> Result<Vec<u8>, String> {
        if length == 0 {
            return Ok(Vec::new());
        }
        let end = offset
            .checked_add(length as u64)
            .ok_or_else(|| "payload read overflow".to_string())?;
        if end > self.blob.size() as u64 {
            return Err("payload read is out of bounds".to_string());
        }
        let slice = self
            .blob
            .slice_with_f64_and_f64(offset as f64, end as f64)
            .map_err(|error| js_error(&error))?;
        blob_to_bytes(&slice).await
    }

    pub async fn stream_all(
        &self,
        mut on_chunk: impl FnMut(&[u8]) -> Result<(), String>,
    ) -> Result<(), String> {
        let mut offset = 0u64;
        let size = self.size();
        while offset < size {
            let take = ((size - offset) as usize).min(CHUNK_READ);
            let bytes = self.read_range(offset, take).await?;
            on_chunk(&bytes)?;
            offset += take as u64;
        }
        Ok(())
    }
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

fn content_id_hex(content_id: &[u8; 16]) -> String {
    content_id
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub async fn list_local_capsules() -> Result<(LocalStorage, Vec<LocalCapsuleEntry>), String> {
    let storage = LocalStorage::open().await?;
    let entries = storage.list().await?;
    Ok((storage, entries))
}

pub async fn create_local_capsule(
    storage: &LocalStorage,
    kind: BundleKind,
    inputs: &[BundleInput],
    cipher: CipherSuite,
    protections: Vec<ProtectionSpec>,
    mut on_progress: impl FnMut(String, f32),
) -> Result<String, String> {
    if protections.is_empty() {
        return Err("Add at least one key protection before creating a capsule".to_string());
    }
    on_progress("Processing files and compression...".to_string(), 0.0);
    let plan = BundlePlan::plan(
        kind,
        inputs.iter().map(BundleInput::descriptor).collect(),
        Vec::new(),
    )
    .map_err(|error| error.to_string())?;
    let prepared = prepare_bundle_with_progress(&plan, inputs, |done, total| {
        let total = total.max(1);
        on_progress(
            format!("Processing and compressing · {done}/{total} blocks"),
            2.0 + 16.0 * done as f32 / total as f32,
        );
    })
    .await?;
    on_progress("Preparing encrypted metadata...".to_string(), 20.0);
    sleep_ms(0).await;
    let content_key = generate_content_key()?;
    let mut nonce = vec![0u8; cipher.nonce_len()];
    getrandom::fill(&mut nonce).map_err(|error| format!("nonce generation failed: {error}"))?;
    let descriptor = CapsuleDescriptor::for_bundle(
        random_content_id().map_err(|error| error.to_string())?,
        cipher,
        nonce.clone(),
        &prepared.manifest,
    )
    .map_err(|error| error.to_string())?;
    let descriptor_bytes = descriptor.encode().map_err(|error| error.to_string())?;
    let descriptor_hash = descriptor_hash(&descriptor_bytes);
    let keyring = build_keyring(&descriptor, &descriptor_hash, &content_key, protections)
        .map_err(|error| error.to_string())?;
    let encrypted_metadata = encrypt_metadata(&content_key, &prepared.encoded_manifest)
        .map_err(|error| error.to_string())?;
    let commitment = seal_capsule_commitment_for_content(
        &content_key,
        &descriptor,
        &descriptor_bytes,
        &encrypted_metadata,
        &prepared.encoded_manifest,
        &prepared.archive_hash,
    )
    .map_err(|error| error.to_string())?;
    let prefix = encode_prefix(
        &descriptor,
        &keyring,
        &encrypted_metadata,
        descriptor.ciphertext_length,
    )
    .map_err(|error| error.to_string())?;
    let id = content_id_hex(&descriptor.content_id);
    storage.write_meta(&id, &prefix).await?;
    let mut writer = storage.open_payload_writer(&id).await?;
    let result = stream_created_payload(
        &plan,
        inputs,
        &prepared,
        &content_key,
        &nonce,
        cipher,
        descriptor.chunk_count,
        &mut writer,
        &commitment,
        &mut on_progress,
    )
    .await;
    match result {
        Ok(()) => {
            writer.finish().await?;
            Ok(id)
        }
        Err(error) => {
            writer.abort().await;
            let _ = storage.remove_meta(&id).await;
            Err(error)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn stream_created_payload(
    plan: &BundlePlan,
    inputs: &[BundleInput],
    prepared: &PreparedBundle,
    content_key: &[u8; 32],
    nonce: &[u8],
    cipher: CipherSuite,
    expected_chunks: u32,
    writer: &mut LocalPayloadWriter,
    commitment: &[u8],
    on_progress: &mut impl FnMut(String, f32),
) -> Result<(), String> {
    let cipher_kind = match cipher {
        CipherSuite::ChaCha20Poly1305 => ContentCipherKind::ChaCha20Poly1305,
        CipherSuite::XChaCha20Poly1305 => ContentCipherKind::XChaCha20Poly1305,
    };
    let mut encoder = ContentStreamEncoder::new(cipher_kind, content_key, nonce)?;
    let mut pending = Vec::with_capacity(CHUNK_READ + 65536);
    let total_blocks = plan.blocks.len().max(1);
    let total_archive = prepared.manifest.archive_size;
    let ciphertext_len = get_ciphertext_size(
        usize::try_from(total_archive).map_err(|_| "archive too large".to_string())?,
    ) as u64;
    let total_payload = ciphertext_len
        .checked_add(commitment.len() as u64)
        .ok_or_else(|| "payload size overflow".to_string())?;
    let mut encrypted_input_bytes = 0u64;
    let mut written_bytes = 0u64;
    let overall = |encrypted: u64, written: u64| -> f32 {
        let encrypted_fraction = if total_archive == 0 {
            0.0
        } else {
            (encrypted as f32 / total_archive as f32).clamp(0.0, 1.0)
        };
        let written_fraction = (written as f32 / total_payload.max(1) as f32).clamp(0.0, 1.0);
        (20.0 + 35.0 * encrypted_fraction + 40.0 * written_fraction).clamp(0.0, 95.0)
    };
    for (block_index, block) in plan.blocks.iter().enumerate() {
        on_progress(
            format!(
                "Compressing block {}/{} · {} / {} encrypted",
                block_index + 1,
                total_blocks,
                format_size(encrypted_input_bytes.min(total_archive)),
                format_size(total_archive)
            ),
            overall(encrypted_input_bytes, written_bytes),
        );
        sleep_ms(0).await;
        let compressed = build_compressed_block(block, inputs).await?;
        if compressed.len() != prepared.compressed_sizes[block_index] as usize {
            return Err("compression output changed between passes".to_string());
        }
        let mut offset = 0usize;
        while offset < compressed.len() {
            let end = (offset + 65536).min(compressed.len());
            encoder.push(&compressed[offset..end], &mut pending)?;
            encrypted_input_bytes = encrypted_input_bytes
                .saturating_add((end - offset) as u64)
                .min(total_archive);
            offset = end;
            let chunks_written = encoder.chunks_written();
            on_progress(
                format!(
                    "Encrypting chunk {}/{} · {} / {}",
                    chunks_written.min(expected_chunks),
                    expected_chunks,
                    format_size(encrypted_input_bytes),
                    format_size(total_archive)
                ),
                overall(encrypted_input_bytes, written_bytes),
            );
            if chunks_written.is_multiple_of(4) || end >= compressed.len() {
                sleep_ms(0).await;
            }
            while pending.len() >= CHUNK_READ {
                let rest = pending.split_off(CHUNK_READ);
                let batch = std::mem::replace(&mut pending, rest);
                let next_written = written_bytes
                    .checked_add(batch.len() as u64)
                    .ok_or_else(|| "payload size overflow".to_string())?;
                on_progress(
                    format!(
                        "Writing encrypted payload · {} / {}",
                        format_size(next_written.min(total_payload)),
                        format_size(total_payload)
                    ),
                    overall(encrypted_input_bytes, next_written),
                );
                writer.write(&batch).await?;
                written_bytes = next_written;
                sleep_ms(0).await;
            }
        }
    }
    let chunks = encoder.finish(&mut pending)?;
    if chunks != expected_chunks {
        return Err("content chunk count changed unexpectedly".to_string());
    }
    if !pending.is_empty() {
        let batch = std::mem::take(&mut pending);
        let next_written = written_bytes
            .checked_add(batch.len() as u64)
            .ok_or_else(|| "payload size overflow".to_string())?;
        on_progress(
            format!(
                "Writing encrypted payload · {} / {}",
                format_size(next_written.min(total_payload)),
                format_size(total_payload)
            ),
            overall(total_archive, next_written),
        );
        writer.write(&batch).await?;
        written_bytes = next_written;
    }
    on_progress(
        "Sealing capsule final commitment".to_string(),
        overall(total_archive, written_bytes),
    );
    sleep_ms(0).await;
    writer.write(commitment).await?;
    written_bytes = written_bytes.saturating_add(commitment.len() as u64);
    if written_bytes != total_payload {
        return Err("capsule payload size changed unexpectedly".to_string());
    }
    on_progress("Capsule sealed".to_string(), 100.0);
    Ok(())
}

pub struct OpenedLocalCapsule {
    pub id: String,
    pub meta_bytes: Vec<u8>,
    pub opened: OpenedCapsule,
    pub reader: LocalPayloadReader,
    pub commitment: Vec<u8>,
}

pub async fn open_local_capsule(
    storage: &LocalStorage,
    id: &str,
    credentials: &CredentialSet,
) -> Result<OpenedLocalCapsule, String> {
    let meta_bytes = storage.read_meta(id).await?;
    let parsed: ParsedCapsulePrefix =
        parse_prefix(&meta_bytes).map_err(|error| error.to_string())?;
    let reader = storage.open_payload_reader(id).await?;
    let expected_size = parsed.header.payload_length.min(MAX_CAPSULE_SIZE);
    if reader.size() != expected_size {
        return Err("Stored capsule payload length does not match its prefix".to_string());
    }
    let commitment_offset = reader
        .size()
        .checked_sub(CAPSULE_COMMITMENT_RECORD_LEN as u64)
        .ok_or_else(|| "Stored capsule payload is truncated".to_string())?;
    let commitment = reader
        .read_range(commitment_offset, CAPSULE_COMMITMENT_RECORD_LEN)
        .await?;
    let opened = open_prefix_with_commitment(&parsed, &commitment, credentials)
        .map_err(|error| error.to_string())?;
    Ok(OpenedLocalCapsule {
        id: id.to_string(),
        meta_bytes,
        opened,
        reader,
        commitment,
    })
}

fn make_cipher(suite: CipherSuite) -> ContentCipherKind {
    match suite {
        CipherSuite::ChaCha20Poly1305 => ContentCipherKind::ChaCha20Poly1305,
        CipherSuite::XChaCha20Poly1305 => ContentCipherKind::XChaCha20Poly1305,
    }
}

pub async fn extract_local_capsule(
    opened: &OpenedLocalCapsule,
    only_file: Option<&str>,
    mut on_progress: impl FnMut(u64, u64),
    mut on_chunk: impl FnMut(ExtractedChunk<'_>) -> Result<(), String>,
) -> Result<(), String> {
    let descriptor = &opened.opened.descriptor;
    let cipher = make_cipher(descriptor.cipher);
    let mut decoder = ContentStreamDecoder::new(
        cipher,
        &opened.opened.content_key,
        &descriptor.nonce,
        descriptor.chunk_count,
        opened.opened.manifest.archive_size,
    )
    .map_err(|error| error.to_string())?;
    let mut extractor = ArchiveExtractor::new(&opened.opened.manifest, only_file)
        .map_err(|error| error.to_string())?;
    let mut plaintext = Vec::new();
    let mut offset = 0u64;
    let total = descriptor.ciphertext_length;
    while offset < total {
        let take = ((total - offset) as usize).min(CHUNK_READ);
        let bytes = opened.reader.read_range(offset, take).await?;
        decoder
            .push(&bytes, &mut plaintext)
            .map_err(|error| error.to_string())?;
        if !plaintext.is_empty() {
            extractor
                .feed(&plaintext, &mut |chunk| {
                    on_chunk(chunk).map_err(mitsuzo_bundle::BundleError::Io)
                })
                .map_err(|error| error.to_string())?;
            plaintext.clear();
        }
        offset += take as u64;
        on_progress(offset, total);
        sleep_ms(0).await;
    }
    decoder.finish().map_err(|error| error.to_string())?;
    let summary = extractor.finish().map_err(|error| error.to_string())?;
    if summary.archive_hash != opened.opened.archive_hash {
        return Err("Archive hash does not match authenticated commitment".to_string());
    }
    Ok(())
}

pub async fn extract_local_file(
    opened: &OpenedLocalCapsule,
    path: &str,
) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    extract_local_capsule(
        opened,
        Some(path),
        |_, _| {},
        |chunk| {
            bytes.extend_from_slice(chunk.data);
            Ok(())
        },
    )
    .await?;
    Ok(bytes)
}

pub async fn extract_local_tar(opened: &OpenedLocalCapsule) -> Result<Vec<Vec<u8>>, String> {
    let mut tar = TarStream::new(&opened.opened.manifest);
    let mut parts = Vec::new();
    extract_local_capsule(
        opened,
        None,
        |_, _| {},
        |chunk| {
            tar.on_chunk(chunk.file_index, chunk.data, &mut |piece| {
                parts.push(piece);
                Ok(())
            })
        },
    )
    .await?;
    tar.finish(&mut |piece| {
        parts.push(piece);
        Ok(())
    })?;
    Ok(parts)
}

pub async fn update_local_keyring(
    storage: &LocalStorage,
    opened: &OpenedLocalCapsule,
    keyring: &Keyring,
) -> Result<OpenedLocalCapsule, String> {
    let prefix = encode_prefix(
        &opened.opened.descriptor,
        keyring,
        &opened.opened.encrypted_metadata,
        opened.opened.descriptor.ciphertext_length,
    )
    .map_err(|error| error.to_string())?;
    storage.write_meta(&opened.id, &prefix).await?;
    let mut next = opened.clone();
    next.meta_bytes = prefix;
    next.opened.keyring = keyring.clone();
    Ok(next)
}

impl Clone for OpenedLocalCapsule {
    fn clone(&self) -> Self {
        Self {
            id: self.id.clone(),
            meta_bytes: self.meta_bytes.clone(),
            opened: self.opened.clone(),
            reader: self.reader.clone(),
            commitment: self.commitment.clone(),
        }
    }
}

pub async fn export_local_capsule(opened: &OpenedLocalCapsule) -> Result<(), String> {
    let mut parts = vec![opened.meta_bytes.clone()];
    opened
        .reader
        .stream_all(|bytes| {
            parts.push(bytes.to_vec());
            Ok(())
        })
        .await?;
    download_blob_parts(
        parts,
        &format!("{}.{CAPSULE_EXTENSION}", opened.id),
        mitsuzo_capsule::CAPSULE_MIME_TYPE,
    )
}

pub async fn export_local_capsule_by_id(storage: &LocalStorage, id: &str) -> Result<(), String> {
    let meta = storage.read_meta(id).await?;
    let reader = storage.open_payload_reader(id).await?;
    let mut parts = vec![meta];
    reader
        .stream_all(|bytes| {
            parts.push(bytes.to_vec());
            Ok(())
        })
        .await?;
    download_blob_parts(
        parts,
        &format!("{}.{CAPSULE_EXTENSION}", id),
        mitsuzo_capsule::CAPSULE_MIME_TYPE,
    )
}

pub fn download_file_bytes(
    bytes: Vec<u8>,
    filename: &str,
    content_type: &str,
) -> Result<(), String> {
    download_blob_parts(vec![bytes], filename, content_type)
}

pub fn download_tar_parts(parts: Vec<Vec<u8>>, filename: &str) -> Result<(), String> {
    download_blob_parts(parts, filename, "application/x-tar")
}

pub fn export_recipient_public_key_file(
    recipient: &mitsuzo_capsule::RecipientPublicKey,
) -> Result<(), String> {
    let json = recipient.to_json().map_err(|error| error.to_string())?;
    let identifier: String = recipient
        .kid
        .iter()
        .take(4)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    download_file_bytes(
        json.into_bytes(),
        &format!("mitsuzo-recipient-{identifier}.json"),
        "application/json",
    )
}

pub async fn import_capsule_file(
    storage: &LocalStorage,
    file: web_sys::File,
) -> Result<String, String> {
    let blob: Blob = file.into();
    if blob.size() < (CAPSULE_HEADER_LEN as f64) {
        return Err("File is too short to be a Mitsuzo capsule".to_string());
    }
    let header_bytes = blob_to_bytes(
        &blob
            .slice_with_f64_and_f64(0.0, CAPSULE_HEADER_LEN as f64)
            .map_err(|error| js_error(&error))?,
    )
    .await?;
    if header_bytes.get(..8) != Some(&mitsuzo_capsule::CAPSULE_MAGIC[..]) {
        return Err("Not a Mitsuzo capsule (missing MITSUCAP magic)".to_string());
    }
    let header = CapsuleHeader::decode(&header_bytes).map_err(|error| error.to_string())?;
    header
        .validate_file_length(blob.size() as u64)
        .map_err(|error| error.to_string())?;
    let prefix_len = header.prefix_length().map_err(|error| error.to_string())?;
    let meta_bytes = blob_to_bytes(
        &blob
            .slice_with_f64_and_f64(0.0, prefix_len as f64)
            .map_err(|error| js_error(&error))?,
    )
    .await?;
    let parsed = parse_prefix(&meta_bytes).map_err(|error| error.to_string())?;
    let id = content_id_hex(&parsed.descriptor.content_id);
    if storage.read_meta(&id).await.is_ok() {
        return Err("A capsule with this content ID is already stored".to_string());
    }
    storage.write_meta(&id, &meta_bytes).await?;
    let mut writer = storage.open_payload_writer(&id).await?;
    let payload_offset = prefix_len as f64;
    let size = blob.size();
    let mut offset = payload_offset;
    while offset < size {
        let end = (offset + CHUNK_READ as f64).min(size);
        let chunk = blob_to_bytes(
            &blob
                .slice_with_f64_and_f64(offset, end)
                .map_err(|error| js_error(&error))?,
        )
        .await?;
        if let Err(error) = writer.write(&chunk).await {
            writer.abort().await;
            let _ = storage.remove_meta(&id).await;
            return Err(error);
        }
        offset = end;
    }
    if let Err(error) = writer.finish().await {
        let _ = storage.remove_meta(&id).await;
        return Err(error);
    }
    Ok(id)
}

fn download_blob_parts(
    parts: Vec<Vec<u8>>,
    filename: &str,
    content_type: &str,
) -> Result<(), String> {
    let array = js_sys::Array::new();
    for part in parts {
        array.push(&owned_uint8_array(&part).into());
    }
    let options = BlobPropertyBag::new();
    options.set_type(content_type);
    let blob = Blob::new_with_u8_array_sequence_and_options(&array, &options)
        .map_err(|error| js_error(&error))?;
    let url = web_sys::Url::create_object_url_with_blob(&blob).map_err(|error| js_error(&error))?;
    let window = web_sys::window().ok_or_else(|| "Failed to get browser window".to_string())?;
    let document = window
        .document()
        .ok_or_else(|| "Failed to get document".to_string())?;
    let anchor = document
        .create_element("a")
        .map_err(|error| js_error(&error))?
        .dyn_into::<web_sys::HtmlAnchorElement>()
        .map_err(|_| "Failed to create download anchor".to_string())?;
    anchor.set_href(&url);
    anchor.set_download(filename);
    anchor.click();
    let _ = web_sys::Url::revoke_object_url(&url);
    Ok(())
}
