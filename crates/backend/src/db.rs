use bitcode::{decode, encode};
use eyre::{Context, eyre};
use mitsuzo_types::{
    AccountRecord, CreatePasteMultiRequest, DataType, KeyEnvelope, PasteInboxListing, PasteMeta,
    RecipientEnvelope,
};
use rand::RngExt;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, ConnectOptions, Database, DatabaseConnection,
    EntityTrait, ExprTrait, QueryFilter, Set, TransactionTrait,
    sea_query::{Expr, OnConflict},
};
use sea_orm_migration::MigratorTrait;
use std::{
    io::{Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::entities::{
    account, chunk, credential, multi_recipient, paste, recipient, recipient_inbox, stat,
};
use crate::rate_limit::RateLimiter;

#[derive(Clone, Debug)]
pub struct MultiRecipientRecord {
    pub envelope: RecipientEnvelope,
    pub recipient_pub: [u8; 32],
    pub xwing_ciphertext: Vec<u8>,
}

fn kid_query_matches(expected: &[u8; 32], provided: &[u8]) -> bool {
    match provided.len() {
        20 => &expected[..20] == provided,
        32 => expected.as_slice() == provided,
        _ => false,
    }
}

#[derive(Clone)]
pub struct DataStore {
    pub(crate) db: DatabaseConnection,
    files_dir: PathBuf,
    /// Serializes paste lifecycle transitions, credential changes, and
    /// destructive filesystem/row cleanup. Public mutating operations run in a
    /// detached task that owns this guard so caller cancellation cannot release
    /// it while blocking filesystem work is still in progress.
    mutation_lock: Arc<Mutex<()>>,
}

#[cfg(test)]
pub(crate) static FORCE_CREDENTIAL_UPDATE_FAILURE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
#[cfg(test)]
static WRITE_CHUNK_TEST_DELAY_MS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

fn epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn day_key(prefix: &str) -> String {
    format!("{}:{}", prefix, epoch_secs() / 86400)
}

fn content_path(files_dir: &Path, uid: &str) -> PathBuf {
    files_dir.join(uid)
}

fn nonce_path(files_dir: &Path, uid: &str) -> PathBuf {
    files_dir.join(format!("{}.nonce", uid))
}

fn temp_chunk_path(files_dir: &Path, uid: &str, chunk_index: u32) -> PathBuf {
    files_dir.join(format!("{}.{}.tmp", uid, chunk_index))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut result: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        result |= x ^ y;
    }
    result == 0
}

/// Write one upload chunk into the paste's content file at its byte offset.
/// Writes to a unique temp file first, then copies into the final file. The
/// caller holds the mutation lock, so no other writer can overlap this I/O.
fn write_chunk_file(
    files_dir: &Path,
    uid: &str,
    chunk_index: u32,
    data: &[u8],
    is_last: bool,
) -> Result<(), ()> {
    let path = content_path(files_dir, uid);
    let temp_path = temp_chunk_path(files_dir, uid, chunk_index);
    let result = (|| {
        let mut temp = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&temp_path)
            .map_err(|_| ())?;
        #[cfg(test)]
        {
            let delay = WRITE_CHUNK_TEST_DELAY_MS.load(std::sync::atomic::Ordering::SeqCst);
            if delay > 0 {
                std::thread::sleep(Duration::from_millis(delay));
            }
        }
        temp.write_all(data).map_err(|_| ())?;
        temp.flush().map_err(|_| ())?;
        drop(temp);

        let mut final_file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(|_| ())?;
        let offset = chunk_index as u64 * mitsuzo_types::UPLOAD_CHUNK_SIZE as u64;
        final_file.seek(SeekFrom::Start(offset)).map_err(|_| ())?;
        final_file.write_all(data).map_err(|_| ())?;
        if is_last {
            final_file
                .set_len(offset + data.len() as u64)
                .map_err(|_| ())?;
        }
        final_file.sync_all().map_err(|_| ())?;
        #[cfg(unix)]
        std::fs::File::open(files_dir)
            .and_then(|dir| dir.sync_all())
            .map_err(|_| ())?;
        Ok(())
    })();
    let _ = std::fs::remove_file(&temp_path);
    result
}

fn reconcile_paste_file(old_path: PathBuf, new_path: &Path) -> eyre::Result<()> {
    if old_path.try_exists()? {
        if new_path.try_exists()? {
            return Err(eyre!(
                "Both {} and {} exist; resolve the storage conflict before restarting",
                old_path.display(),
                new_path.display()
            ));
        }
        std::fs::rename(&old_path, new_path)?;
    }
    Ok(())
}

fn legacy_chunk_len(index: i32, file_len: u64) -> Option<i32> {
    let chunk_size = mitsuzo_types::UPLOAD_CHUNK_SIZE as u64;
    let offset = u64::try_from(index).ok()? * chunk_size;
    let len = std::cmp::min(file_len.checked_sub(offset)?, chunk_size);
    (len > 0).then_some(len as i32)
}

fn upload_is_complete(model: &paste::Model, file_len: u64, mut rows: Vec<chunk::Model>) -> bool {
    use mitsuzo_types::UPLOAD_CHUNK_SIZE;

    let encrypted_chunks = u64::try_from(model.total_chunks).unwrap_or_default();
    if encrypted_chunks == 0 || rows.len() != std::cmp::max(model.received_chunks, 0) as usize {
        return false;
    }
    rows.sort_unstable_by_key(|row| row.chunk_index);
    let num_chunks = file_len.div_ceil(UPLOAD_CHUNK_SIZE as u64);
    if num_chunks == 0 || num_chunks != rows.len() as u64 {
        return false;
    }
    if rows.iter().enumerate().any(|(index, row)| {
        let expected_len = legacy_chunk_len(index as i32, file_len);
        row.chunk_index != index as i32 || expected_len.is_none() || row.chunk_len != expected_len
    }) {
        return false;
    }
    ciphertext_size_is_complete(model, file_len)
}

fn ciphertext_size_is_complete(model: &paste::Model, file_len: u64) -> bool {
    if let Some(expected) = model.expected_size {
        return model.total_chunks > 0
            && u64::try_from(expected).is_ok_and(|size| file_len == size);
    }
    let full_cipher_chunk = mitsuzo_types::CHUNK_SIZE as u64 + 16;
    let max_size = max_cipher_len(model);
    model.total_chunks > 0 && (max_size - full_cipher_chunk + 16..=max_size).contains(&file_len)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn arr32(bytes: &[u8]) -> Option<[u8; 32]> {
    bytes.try_into().ok()
}

pub(crate) fn meta_from_model(m: &paste::Model) -> Option<PasteMeta> {
    Some(PasteMeta {
        blake3_integrity: matches!(
            m.version,
            paste::PasteVersion::Argon2idHkdfSha256ChaCha20Poly1305Blake3
                | paste::PasteVersion::Argon2idHkdfSha256XChaCha20Poly1305Blake3
                | paste::PasteVersion::XWingHkdfSha256ChaCha20Poly1305Blake3
                | paste::PasteVersion::XWingHkdfSha256XChaCha20Poly1305Blake3
        ),
        try_count: std::cmp::max(m.try_count, 0) as u32,
        expiration_timestamp: m.expiration_timestamp as u64,
        data_type: decode::<DataType>(&m.data_type).ok()?,
        filename: m.filename.clone(),
        content_type: m.content_type.clone(),
        total_chunks: std::cmp::max(m.total_chunks, 0) as u32,
        allow_download: m.allow_download,
        burn_after_read: m.burn_after_read,
        recipient_pub: m.recipient_pub.as_deref().and_then(arr32),
        recipient_kid: m.recipient_kid.as_deref().and_then(arr32),
        encrypted_metadata: m.encrypted_metadata.clone(),
        ciphertext_size: m.expected_size.and_then(|size| u64::try_from(size).ok()),
    })
}

fn account_from_model(m: &account::Model) -> Option<AccountRecord> {
    Some(AccountRecord {
        kid: arr32(&m.kid)?,
        pubkey: arr32(&m.pubkey)?,
        name: m.name.clone(),
        created_at: m.created_at as u64,
        xwing_pubkey: m.xwing_pubkey.clone(),
    })
}

fn is_expired(m: &paste::Model) -> bool {
    m.expiration_timestamp > 0 && epoch_secs() >= m.expiration_timestamp as u64
}

fn is_active(m: &paste::Model) -> bool {
    m.state != paste::PasteState::Deleting
        && !m.burned
        && !is_expired(m)
        && !(m.recipient_pub.is_none() && m.try_count <= 0)
}

pub(crate) fn is_downloadable(model: &paste::Model) -> bool {
    matches!(
        model.state,
        paste::PasteState::Finalized | paste::PasteState::LegacyReady
    )
}

pub(crate) fn can_append(model: &paste::Model) -> bool {
    matches!(
        model.state,
        paste::PasteState::Uploading | paste::PasteState::LegacyReady
    )
}

fn remaining_and_ttl(m: &paste::Model) -> (u32, u64) {
    let now = epoch_secs();
    let ttl = if m.expiration_timestamp > 0 && m.expiration_timestamp as u64 > now {
        m.expiration_timestamp as u64 - now
    } else {
        0
    };
    (std::cmp::max(m.try_count, 0) as u32, ttl)
}

fn max_cipher_len(m: &paste::Model) -> u64 {
    if let Some(expected) = m.expected_size {
        return u64::try_from(expected).unwrap_or(0);
    }
    let encrypted_chunks = std::cmp::max(m.total_chunks, 0) as u64;
    let commitment = if meta_from_model(m).is_some_and(|meta| meta.blake3_integrity) {
        mitsuzo_types::BLAKE3_COMMITMENT_CIPHERTEXT_LEN as u64
    } else {
        0
    };
    encrypted_chunks
        .saturating_mul(mitsuzo_types::CHUNK_SIZE as u64 + 16)
        .saturating_add(commitment)
}

pub enum PasswordCheck {
    Matched,
    Wrong { remaining: u32, ttl: u64 },
    Missing { remaining: u32, ttl: u64 },
    NotFound,
    RateLimited,
}

pub(crate) enum OpenContentError {
    NotFound,
    Unauthorized,
    Storage,
}

pub(crate) struct DownloadContent {
    pub(crate) file: tokio::fs::File,
    pub(crate) len: u64,
    pub(crate) key: Option<KeyEnvelope>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppendChunkError {
    NotFound,
    NotUploading,
    Conflict,
    PayloadTooLarge,
    Storage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinalizeOutcome {
    Finalized,
    Incomplete,
    NotFound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteUploadOutcome {
    Deleted,
    NotUploading,
    NotFound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BurnOutcome {
    Burned,
    AlreadyGone,
    NotFound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangePasswordOutcome {
    Updated,
    Stale,
    NotFound,
}

pub enum RegistrationOutcome {
    Pending(AccountRecord),
    Existing(AccountRecord),
    Conflict,
}

impl DataStore {
    /// Generate and atomically claim a paste ID. The database primary key is
    /// the arbiter: concurrent contenders retry after a uniqueness conflict.
    pub async fn create_paste(
        &self,
        header: &mitsuzo_types::CreatePasteHeader,
        xchacha_nonce: Option<[u8; 24]>,
        xwing_ciphertext: Option<&[u8]>,
        blake3_integrity: bool,
        upload_token_hash: &[u8; 32],
    ) -> eyre::Result<String> {
        for _ in 0..100 {
            let candidate = {
                let mut rng = rand::rng();
                rng.random_range(100_000u32..1_000_000).to_string()
            };
            if self
                .try_init_paste(
                    &candidate,
                    header,
                    xchacha_nonce,
                    xwing_ciphertext,
                    blake3_integrity,
                    upload_token_hash,
                )
                .await?
                .is_some()
            {
                return Ok(candidate);
            }
        }
        Err(eyre!("unable to claim a paste ID after 100 attempts"))
    }

    pub async fn new() -> eyre::Result<Self> {
        Self::open(Path::new("database")).await
    }

    /// Open (or create) a store rooted at `database_dir`. Used by the server
    /// with the default `database` directory and by tests with a temp dir.
    pub async fn open(database_dir: &Path) -> eyre::Result<Self> {
        std::fs::create_dir_all(database_dir).wrap_err("Failed to create database directory")?;

        // This release stores everything in SQLite and no longer bundles the
        // Sled importer. If an old Sled installation is still present, point
        // the operator at the transitional release instead of silently
        // starting with an empty database.
        let legacy_sled = database_dir.join("db");
        let legacy_stats = database_dir.join("stats");
        if legacy_sled.exists() || legacy_stats.exists() {
            return Err(eyre!(
                "Found a legacy Sled database in '{}'. This version stores pastes \
                 in SQLite and no longer supports Sled.\n\
                 To migrate existing pastes, first run v0.13.2 (which imports \
                 Sled data into SQLite), then upgrade to this version.\n\
                 If you do not need the old data, move '{}' aside (for example, \
                 rename it to 'database.old') and start this version with an \
                 empty database.",
                database_dir.display(),
                database_dir.display(),
            ));
        }

        let sqlite_path = database_dir.join("mitsuzo.sqlite");
        let sqlite_url = format!("sqlite://{}?mode=rwc", sqlite_path.display());
        let mut options = ConnectOptions::new(sqlite_url);
        options.sqlx_logging(false).max_connections(5);
        options.map_sqlx_sqlite_opts(|opts| {
            opts.busy_timeout(Duration::from_secs(10))
                .journal_mode(sea_orm::sqlx::sqlite::SqliteJournalMode::Wal)
                .foreign_keys(true)
                .pragma("secure_delete", "ON")
        });
        let db = Database::connect(options)
            .await
            .wrap_err("Failed to connect to SQLite")?;

        mitsuzo_migration::Migrator::up(&db, None)
            .await
            .wrap_err("Failed to apply SeaORM migrations")?;

        let files_dir = database_dir.join("files");
        std::fs::create_dir_all(&files_dir)
            .wrap_err("Failed to create database/files directory")?;
        let store = Self {
            db,
            files_dir,
            mutation_lock: Arc::new(Mutex::new(())),
        };
        store
            .reconcile_storage()
            .await
            .wrap_err("Failed to reconcile paste files")?;
        store
            .reconcile_accounts()
            .await
            .wrap_err("Failed to reconcile accounts")?;
        Ok(store)
    }

    async fn reconcile_storage(&self) -> eyre::Result<()> {
        let models = paste::Entity::find()
            .filter(paste::Column::StorageReconciled.eq(false))
            .all(&self.db)
            .await?;
        for model in models {
            let txn = self.db.begin().await?;
            // Obtain the SQLite write lock before renaming files. The flag is
            // committed only after both renames and all row repairs succeed.
            let claimed = paste::Entity::update_many()
                .col_expr(paste::Column::StorageReconciled, Expr::value(true))
                .filter(paste::Column::Uid.eq(model.uid.clone()))
                .filter(paste::Column::StorageReconciled.eq(false))
                .exec(&txn)
                .await?;
            if claimed.rows_affected == 0 {
                txn.rollback().await?;
                continue;
            }

            let content = content_path(&self.files_dir, &model.uid);
            let nonce = nonce_path(&self.files_dir, &model.uid);
            if model.uid != model.id {
                reconcile_paste_file(content_path(&self.files_dir, &model.id), &content)?;
                reconcile_paste_file(nonce_path(&self.files_dir, &model.id), &nonce)?;
            }
            #[cfg(unix)]
            std::fs::File::open(&self.files_dir)?.sync_all()?;

            let mut rows = chunk::Entity::find()
                .filter(chunk::Column::PasteUid.eq(model.uid.clone()))
                .all(&txn)
                .await?;
            let has_no_legacy_chunk_records = model.upload_token_hash.is_none() && rows.is_empty();
            if has_no_legacy_chunk_records || rows.iter().any(|row| row.chunk_len.is_none()) {
                let file_len = match std::fs::metadata(&content) {
                    Ok(metadata) => metadata.len(),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
                    Err(error) => return Err(error.into()),
                };
                for row in &mut rows {
                    if row.chunk_len.is_none() {
                        let len = legacy_chunk_len(row.chunk_index, file_len);
                        chunk::Entity::update_many()
                            .col_expr(chunk::Column::ChunkLen, Expr::value(len))
                            .filter(chunk::Column::PasteUid.eq(model.uid.clone()))
                            .filter(chunk::Column::ChunkIndex.eq(row.chunk_index))
                            .exec(&txn)
                            .await?;
                        row.chunk_len = len;
                    }
                }
                if model.state != paste::PasteState::Deleting {
                    let has_nonce = nonce.try_exists()? || model.content_nonce.is_some();
                    let complete = if has_no_legacy_chunk_records {
                        ciphertext_size_is_complete(&model, file_len)
                    } else {
                        upload_is_complete(&model, file_len, rows)
                    };
                    let may_resume = model.upload_token_hash.is_some()
                        && file_len % mitsuzo_types::UPLOAD_CHUNK_SIZE as u64 == 0
                        && file_len < max_cipher_len(&model);
                    let next_state = match (has_nonce && complete, may_resume) {
                        (true, true) => "legacy-ready",
                        (true, false) => "finalized",
                        (false, _) => "uploading",
                    };
                    paste::Entity::update_many()
                        .col_expr(paste::Column::State, Expr::value(next_state))
                        .filter(paste::Column::Uid.eq(model.uid.clone()))
                        .exec(&txn)
                        .await?;
                }
            }

            // Older versions could drop an inbox entry while its paste was
            // uploading. Recover the listing from the paste if it is missing.
            if let Some(kid) = model.recipient_kid.clone() {
                let listing = PasteInboxListing {
                    id: model.id.clone(),
                    data_type: decode(&model.data_type)
                        .map_err(|error| eyre!("Invalid paste type for {}: {error}", model.id))?,
                    filename: model.filename.clone(),
                    created_at: 0,
                };
                recipient_inbox::Entity::insert(recipient_inbox::ActiveModel {
                    recipient_kid: Set(kid),
                    paste_uid: Set(model.uid.clone()),
                    listing: Set(encode(&listing)),
                })
                .on_conflict(
                    OnConflict::columns([
                        recipient_inbox::Column::RecipientKid,
                        recipient_inbox::Column::PasteUid,
                    ])
                    .do_nothing()
                    .to_owned(),
                )
                .exec_without_returning(&txn)
                .await?;
            }
            txn.commit().await?;
        }
        Ok(())
    }

    async fn reconcile_accounts(&self) -> eyre::Result<()> {
        let txn = self.db.begin().await?;
        let accounts = account::Entity::find()
            .filter(account::Column::Revision.lt(0))
            .all(&txn)
            .await?;
        for model in accounts {
            // A legacy ID already identifies its X25519 public key. An X-Wing
            // ID never established possession of both keys in the old schema.
            let is_legacy = arr32(&model.pubkey)
                .is_some_and(|key| model.kid == mitsuzo_core::kid_from_pubkey(&key));
            account::Entity::update_many()
                .col_expr(
                    account::Column::Verified,
                    Expr::value(model.verified && is_legacy),
                )
                .col_expr(account::Column::Revision, Expr::value(0))
                .filter(account::Column::Kid.eq(model.kid))
                .filter(account::Column::Revision.lt(0))
                .exec(&txn)
                .await?;
        }
        txn.commit().await?;
        Ok(())
    }

    async fn paste_by_uid_raw(&self, uid: &str) -> Option<paste::Model> {
        paste::Entity::find()
            .filter(paste::Column::Uid.eq(uid.to_owned()))
            .one(&self.db)
            .await
            .ok()
            .flatten()
    }

    async fn paste_by_public_id_raw(&self, id: &str) -> Option<paste::Model> {
        paste::Entity::find_by_id(id.to_owned())
            .one(&self.db)
            .await
            .ok()
            .flatten()
    }

    /// Resolve the immutable internal id and current active state for a public
    /// six-digit alias. All subsequent operations must use the returned uid.
    pub async fn resolve_paste(&self, id: &str) -> Option<paste::Model> {
        self.paste_by_public_id_raw(id).await.filter(is_active)
    }

    pub(crate) async fn verify_password_attempt(
        &self,
        uid: &str,
        provided: Option<&[u8; 32]>,
        limiter: &RateLimiter,
        client_ip: &str,
    ) -> eyre::Result<PasswordCheck> {
        let store = self.clone();
        let uid = uid.to_owned();
        let provided = provided.copied();
        let limiter = limiter.clone();
        let ip_key = format!("password-attempt:ip:{client_ip}");
        let paste_key = format!("password-attempt:paste:{client_ip}:{uid}");
        tokio::spawn(async move {
            let _guard = store.mutation_lock.lock().await;
            store
                .verify_password_attempt_locked(
                    &uid,
                    provided.as_ref(),
                    &limiter,
                    &[(&ip_key, 30, 60), (&paste_key, 10, 60)],
                )
                .await
        })
        .await
        .map_err(|e| eyre!("password verification task failed: {e}"))?
    }

    async fn verify_password_attempt_locked(
        &self,
        uid: &str,
        provided: Option<&[u8; 32]>,
        limiter: &RateLimiter,
        limits: &[(&str, usize, u64)],
    ) -> eyre::Result<PasswordCheck> {
        // Keep the budget check and failed-attempt accounting under the same
        // lock as credential verification and updates.
        if !limiter.allows_many(limits).await {
            return Ok(PasswordCheck::RateLimited);
        }
        let Some(model) = self.paste_by_uid_raw(uid).await else {
            return Ok(PasswordCheck::NotFound);
        };
        if !is_active(&model) || !is_downloadable(&model) {
            return Ok(PasswordCheck::NotFound);
        }
        let Some(row) = credential::Entity::find_by_id(uid.to_owned())
            .one(&self.db)
            .await
            .wrap_err("Failed to load paste credentials")?
        else {
            return Ok(PasswordCheck::NotFound);
        };
        let Some(stored) = row.password_hash else {
            return Ok(PasswordCheck::NotFound);
        };
        if provided.is_some_and(|provided| constant_time_eq(provided, &stored)) {
            return Ok(PasswordCheck::Matched);
        }
        if !limiter.check_many(limits).await {
            return Ok(PasswordCheck::RateLimited);
        }
        if provided.is_none() {
            let (remaining, ttl) = remaining_and_ttl(&model);
            return Ok(PasswordCheck::Missing { remaining, ttl });
        }

        let updated = paste::Entity::update_many()
            .col_expr(
                paste::Column::TryCount,
                Expr::col(paste::Column::TryCount).sub(1),
            )
            .filter(paste::Column::Uid.eq(uid.to_owned()))
            .filter(paste::Column::TryCount.gt(0))
            .exec(&self.db)
            .await
            .wrap_err("Failed to decrement paste try count")?;
        if updated.rows_affected == 0 {
            return Ok(PasswordCheck::NotFound);
        }
        let Some(model) = self.paste_by_uid_raw(uid).await else {
            return Ok(PasswordCheck::Wrong {
                remaining: 0,
                ttl: 0,
            });
        };
        let (remaining, ttl) = remaining_and_ttl(&model);
        if remaining == 0 {
            if let Err(error) = self.begin_deleting_and_purge_locked(uid, None).await {
                tracing::warn!(%uid, %error, "failed to purge exhausted paste");
            }
            return Ok(PasswordCheck::Wrong {
                remaining: 0,
                ttl: 0,
            });
        }
        Ok(PasswordCheck::Wrong { remaining, ttl })
    }

    /// Return active paste metadata by public id.
    pub async fn get_meta(&self, id: &str) -> Option<PasteMeta> {
        meta_from_model(&self.resolve_paste(id).await?)
    }

    pub async fn init_paste(
        &self,
        id: &str,
        header: &mitsuzo_types::CreatePasteHeader,
        xchacha_nonce: Option<[u8; 24]>,
        xwing_ciphertext: Option<&[u8]>,
        blake3_integrity: bool,
        upload_token_hash: &[u8; 32],
    ) -> eyre::Result<String> {
        self.try_init_paste(
            id,
            header,
            xchacha_nonce,
            xwing_ciphertext,
            blake3_integrity,
            upload_token_hash,
        )
        .await?
        .ok_or_else(|| eyre!("Paste ID already in use"))
    }

    async fn try_init_paste(
        &self,
        id: &str,
        header: &mitsuzo_types::CreatePasteHeader,
        xchacha_nonce: Option<[u8; 24]>,
        xwing_ciphertext: Option<&[u8]>,
        blake3_integrity: bool,
        upload_token_hash: &[u8; 32],
    ) -> eyre::Result<Option<String>> {
        let expiration_timestamp = match header.ttl_seconds {
            Some(ttl) if ttl > 0 => (epoch_secs() + u64::from(ttl)) as i64,
            _ => 0,
        };
        let uid = Uuid::now_v7().to_string();

        let txn = self
            .db
            .begin()
            .await
            .wrap_err("Failed to begin transaction")?;

        let inserted = paste::Entity::insert(paste::ActiveModel {
            uid: Set(uid.clone()),
            version: Set(if blake3_integrity {
                match (xwing_ciphertext.is_some(), xchacha_nonce.is_some()) {
                    (true, true) => paste::PasteVersion::XWingHkdfSha256XChaCha20Poly1305Blake3,
                    (true, false) => paste::PasteVersion::XWingHkdfSha256ChaCha20Poly1305Blake3,
                    (false, true) => paste::PasteVersion::Argon2idHkdfSha256XChaCha20Poly1305Blake3,
                    (false, false) => paste::PasteVersion::Argon2idHkdfSha256ChaCha20Poly1305Blake3,
                }
            } else if xwing_ciphertext.is_some() && xchacha_nonce.is_some() {
                paste::PasteVersion::XWingHkdfSha256XChaCha20Poly1305
            } else if xwing_ciphertext.is_some() {
                paste::PasteVersion::XWingHkdfSha256ChaCha20Poly1305
            } else if xchacha_nonce.is_some() && header.recipient.is_some() {
                paste::PasteVersion::X25519HkdfSha256XChaCha20Poly1305
            } else if xchacha_nonce.is_some() {
                paste::PasteVersion::Argon2idHkdfSha256XChaCha20Poly1305
            } else if header.recipient.is_some() {
                paste::PasteVersion::X25519HkdfSha256ChaCha20Poly1305
            } else {
                paste::PasteVersion::Argon2idHkdfSha256ChaCha20Poly1305
            }),
            id: Set(id.to_owned()),
            try_count: Set(header.try_count.unwrap_or(0) as i32),
            expiration_timestamp: Set(expiration_timestamp),
            data_type: Set(encode(&header.data_type)),
            filename: Set(header.filename.clone()),
            content_type: Set(header.content_type.clone()),
            total_chunks: Set(header.total_chunks as i32),
            received_chunks: Set(0),
            allow_download: Set(header.allow_download),
            burn_after_read: Set(header.burn_after_read),
            recipient_pub: Set(header.recipient_pub.map(|v| v.to_vec())),
            recipient_kid: Set(header.recipient.as_ref().map(|r| r.recipient_kid.to_vec())),
            burn_receipt_hash: Set(header.burn_receipt_hash.to_vec()),
            burned: Set(false),
            upload_token_hash: Set(Some(upload_token_hash.to_vec())),
            state: Set(paste::PasteState::Uploading),
            storage_reconciled: Set(true),
            content_nonce: Set(Some(
                xchacha_nonce
                    .as_ref()
                    .map_or(header.nonce.as_slice(), |nonce| nonce.as_slice())
                    .to_vec(),
            )),
            encrypted_metadata: Set(None),
            expected_size: Set(None),
        })
        .on_conflict(
            OnConflict::column(paste::Column::Id)
                .do_nothing()
                .to_owned(),
        )
        .exec_without_returning(&txn)
        .await
        .wrap_err("Failed to insert paste")?;

        if inserted == 0 {
            txn.rollback().await?;
            return Ok(None);
        }

        if header.recipient.is_none() {
            credential::ActiveModel {
                paste_uid: Set(uid.clone()),
                salt: Set(header.salt.map(|v| v.to_vec())),
                password_hash: Set(header.password_hash.map(|v| v.to_vec())),
                wrap_nonce: Set(header.key.as_ref().map(|k| k.wrap_nonce.to_vec())),
                wrapped_key: Set(header.key.as_ref().map(|k| k.wrapped_key.to_vec())),
            }
            .insert(&txn)
            .await
            .wrap_err("Failed to insert paste credentials")?;
        }

        if let Some(recipient) = &header.recipient {
            recipient::ActiveModel {
                paste_uid: Set(uid.clone()),
                recipient_kid: Set(recipient.recipient_kid.to_vec()),
                ephemeral_pub: Set(recipient.ephemeral_pub.to_vec()),
                nonce: Set(recipient.nonce.to_vec()),
                sealed_cek: Set(recipient.sealed_cek.to_vec()),
                xwing_ciphertext: Set(xwing_ciphertext.map(|v| v.to_vec())),
            }
            .insert(&txn)
            .await
            .wrap_err("Failed to insert recipient envelope")?;

            let listing = PasteInboxListing {
                id: id.to_owned(),
                data_type: header.data_type.clone(),
                filename: header.filename.clone(),
                created_at: epoch_secs(),
            };
            recipient_inbox::ActiveModel {
                recipient_kid: Set(recipient.recipient_kid.to_vec()),
                paste_uid: Set(uid.clone()),
                listing: Set(encode(&listing)),
            }
            .insert(&txn)
            .await
            .wrap_err("Failed to insert recipient inbox listing")?;
        }

        txn.commit().await.wrap_err("Failed to commit paste")?;

        self.increment_stat("pastes_all_time").await;
        self.increment_stat(&day_key("pastes_day")).await;
        Ok(Some(uid))
    }

    /// Create a v2 encrypted-bundle paste. The server stores only auth,
    /// lifecycle, sizes, nonce, and the opaque encrypted metadata blob.
    pub async fn create_paste_v2(
        &self,
        request: &mitsuzo_types::CreatePasteV2Request,
        upload_token_hash: &[u8; 32],
    ) -> eyre::Result<String> {
        self.create_encrypted_paste(request, upload_token_hash, false)
            .await
    }

    /// Create a capsule-backed v3 paste. Storage stays identical to v2 except
    /// for the protocol version marker.
    pub async fn create_paste_capsule_v3(
        &self,
        request: &mitsuzo_types::CreatePasteV2Request,
        upload_token_hash: &[u8; 32],
    ) -> eyre::Result<String> {
        self.create_encrypted_paste(request, upload_token_hash, true)
            .await
    }

    /// Create a protocol v2 encrypted-bundle paste addressed to multiple
    /// recipient accounts. Each recipient gets an independent envelope stored
    /// in `paste_multi_recipients`; the legacy recipient columns hold the
    /// first recipient so existing active-mode checks stay consistent.
    pub async fn create_paste_multi(
        &self,
        request: &CreatePasteMultiRequest,
        upload_token_hash: &[u8; 32],
    ) -> eyre::Result<String> {
        let expected_size = i64::try_from(request.ciphertext_size)
            .map_err(|_| eyre!("Ciphertext size does not fit in storage integer"))?;
        for _ in 0..100 {
            let candidate = {
                let mut rng = rand::rng();
                rng.random_range(100_000u32..1_000_000).to_string()
            };
            if self
                .try_init_paste_multi(&candidate, request, expected_size, upload_token_hash)
                .await?
                .is_some()
            {
                return Ok(candidate);
            }
        }
        Err(eyre!("unable to claim a paste ID after 100 attempts"))
    }

    async fn try_init_paste_multi(
        &self,
        id: &str,
        request: &CreatePasteMultiRequest,
        expected_size: i64,
        upload_token_hash: &[u8; 32],
    ) -> eyre::Result<Option<String>> {
        use mitsuzo_types::CipherSuite;
        let first = request
            .recipients
            .first()
            .ok_or_else(|| eyre!("multi-recipient paste has no recipients"))?;
        let expiration_timestamp = match request.ttl_seconds {
            Some(ttl) if ttl > 0 => (epoch_secs() + u64::from(ttl)) as i64,
            _ => 0,
        };
        let uid = Uuid::now_v7().to_string();
        let version = match request.cipher {
            CipherSuite::ChaCha20Poly1305 => {
                paste::PasteVersion::V2XWingHkdfSha256ChaCha20Poly1305EncryptedBundle
            }
            CipherSuite::XChaCha20Poly1305 => {
                paste::PasteVersion::V2XWingHkdfSha256XChaCha20Poly1305EncryptedBundle
            }
        };
        let txn = self
            .db
            .begin()
            .await
            .wrap_err("Failed to begin transaction")?;
        let inserted = paste::Entity::insert(paste::ActiveModel {
            uid: Set(uid.clone()),
            version: Set(version),
            id: Set(id.to_owned()),
            try_count: Set(0),
            expiration_timestamp: Set(expiration_timestamp),
            data_type: Set(encode(&DataType::Bundle)),
            filename: Set(None),
            content_type: Set(None),
            total_chunks: Set(request.total_chunks as i32),
            received_chunks: Set(0),
            allow_download: Set(request.allow_download),
            burn_after_read: Set(request.burn_after_read),
            recipient_pub: Set(Some(first.recipient_pub.to_vec())),
            recipient_kid: Set(Some(first.recipient.recipient_kid.to_vec())),
            burn_receipt_hash: Set(request.burn_receipt_hash.to_vec()),
            burned: Set(false),
            upload_token_hash: Set(Some(upload_token_hash.to_vec())),
            state: Set(paste::PasteState::Uploading),
            storage_reconciled: Set(true),
            content_nonce: Set(Some(request.nonce.clone())),
            encrypted_metadata: Set(Some(request.encrypted_metadata.clone())),
            expected_size: Set(Some(expected_size)),
        })
        .on_conflict(
            OnConflict::column(paste::Column::Id)
                .do_nothing()
                .to_owned(),
        )
        .exec_without_returning(&txn)
        .await
        .wrap_err("Failed to insert paste")?;
        if inserted == 0 {
            txn.rollback().await?;
            return Ok(None);
        }
        let listing = PasteInboxListing {
            id: id.to_owned(),
            data_type: DataType::Bundle,
            filename: None,
            created_at: epoch_secs(),
        };
        for recipient in &request.recipients {
            multi_recipient::ActiveModel {
                paste_uid: Set(uid.clone()),
                recipient_kid: Set(recipient.recipient.recipient_kid.to_vec()),
                recipient_pub: Set(recipient.recipient_pub.to_vec()),
                ephemeral_pub: Set(recipient.recipient.ephemeral_pub.to_vec()),
                nonce: Set(recipient.recipient.nonce.to_vec()),
                sealed_cek: Set(recipient.recipient.sealed_cek.to_vec()),
                xwing_ciphertext: Set(recipient.xwing_ciphertext.clone()),
            }
            .insert(&txn)
            .await
            .wrap_err("Failed to insert multi-recipient envelope")?;
            recipient_inbox::ActiveModel {
                recipient_kid: Set(recipient.recipient.recipient_kid.to_vec()),
                paste_uid: Set(uid.clone()),
                listing: Set(encode(&listing)),
            }
            .insert(&txn)
            .await
            .wrap_err("Failed to insert recipient inbox listing")?;
        }
        txn.commit().await.wrap_err("Failed to commit paste")?;
        self.increment_stat("pastes_all_time").await;
        self.increment_stat(&day_key("pastes_day")).await;
        Ok(Some(uid))
    }

    async fn create_encrypted_paste(
        &self,
        request: &mitsuzo_types::CreatePasteV2Request,
        upload_token_hash: &[u8; 32],
        capsule: bool,
    ) -> eyre::Result<String> {
        let expected_size = i64::try_from(request.ciphertext_size)
            .map_err(|_| eyre!("Ciphertext size does not fit in storage integer"))?;
        for _ in 0..100 {
            let candidate = {
                let mut rng = rand::rng();
                rng.random_range(100_000u32..1_000_000).to_string()
            };
            if self
                .try_init_paste_v2(
                    &candidate,
                    request,
                    expected_size,
                    upload_token_hash,
                    capsule,
                )
                .await?
                .is_some()
            {
                return Ok(candidate);
            }
        }
        Err(eyre!("unable to claim a paste ID after 100 attempts"))
    }

    async fn try_init_paste_v2(
        &self,
        id: &str,
        request: &mitsuzo_types::CreatePasteV2Request,
        expected_size: i64,
        upload_token_hash: &[u8; 32],
        capsule: bool,
    ) -> eyre::Result<Option<String>> {
        use mitsuzo_types::CipherSuite;
        let expiration_timestamp = match request.ttl_seconds {
            Some(ttl) if ttl > 0 => (epoch_secs() + u64::from(ttl)) as i64,
            _ => 0,
        };
        let uid = Uuid::now_v7().to_string();
        let version = match (capsule, request.recipient.is_some(), request.cipher) {
            (false, false, CipherSuite::ChaCha20Poly1305) => {
                paste::PasteVersion::V2Argon2idHkdfSha256ChaCha20Poly1305EncryptedBundle
            }
            (false, false, CipherSuite::XChaCha20Poly1305) => {
                paste::PasteVersion::V2Argon2idHkdfSha256XChaCha20Poly1305EncryptedBundle
            }
            (false, true, CipherSuite::ChaCha20Poly1305) => {
                paste::PasteVersion::V2XWingHkdfSha256ChaCha20Poly1305EncryptedBundle
            }
            (false, true, CipherSuite::XChaCha20Poly1305) => {
                paste::PasteVersion::V2XWingHkdfSha256XChaCha20Poly1305EncryptedBundle
            }
            (true, false, CipherSuite::ChaCha20Poly1305) => {
                paste::PasteVersion::V3CapsuleArgon2idHkdfSha256ChaCha20Poly1305
            }
            (true, false, CipherSuite::XChaCha20Poly1305) => {
                paste::PasteVersion::V3CapsuleArgon2idHkdfSha256XChaCha20Poly1305
            }
            (true, true, CipherSuite::ChaCha20Poly1305) => {
                paste::PasteVersion::V3CapsuleXWingHkdfSha256ChaCha20Poly1305
            }
            (true, true, CipherSuite::XChaCha20Poly1305) => {
                paste::PasteVersion::V3CapsuleXWingHkdfSha256XChaCha20Poly1305
            }
        };
        let txn = self
            .db
            .begin()
            .await
            .wrap_err("Failed to begin transaction")?;
        let inserted = paste::Entity::insert(paste::ActiveModel {
            uid: Set(uid.clone()),
            version: Set(version),
            id: Set(id.to_owned()),
            try_count: Set(request.try_count.unwrap_or(0) as i32),
            expiration_timestamp: Set(expiration_timestamp),
            data_type: Set(encode(&DataType::Bundle)),
            filename: Set(None),
            content_type: Set(None),
            total_chunks: Set(request.total_chunks as i32),
            received_chunks: Set(0),
            allow_download: Set(request.allow_download),
            burn_after_read: Set(request.burn_after_read),
            recipient_pub: Set(request.recipient_pub.map(|value| value.to_vec())),
            recipient_kid: Set(request
                .recipient
                .as_ref()
                .map(|recipient| recipient.recipient_kid.to_vec())),
            burn_receipt_hash: Set(request.burn_receipt_hash.to_vec()),
            burned: Set(false),
            upload_token_hash: Set(Some(upload_token_hash.to_vec())),
            state: Set(paste::PasteState::Uploading),
            storage_reconciled: Set(true),
            content_nonce: Set(Some(request.nonce.clone())),
            encrypted_metadata: Set(Some(request.encrypted_metadata.clone())),
            expected_size: Set(Some(expected_size)),
        })
        .on_conflict(
            OnConflict::column(paste::Column::Id)
                .do_nothing()
                .to_owned(),
        )
        .exec_without_returning(&txn)
        .await
        .wrap_err("Failed to insert paste")?;

        if inserted == 0 {
            txn.rollback().await?;
            return Ok(None);
        }

        if request.recipient.is_none() {
            credential::ActiveModel {
                paste_uid: Set(uid.clone()),
                salt: Set(request.salt.map(|value| value.to_vec())),
                password_hash: Set(request.password_hash.map(|value| value.to_vec())),
                wrap_nonce: Set(request.key.as_ref().map(|key| key.wrap_nonce.to_vec())),
                wrapped_key: Set(request.key.as_ref().map(|key| key.wrapped_key.to_vec())),
            }
            .insert(&txn)
            .await
            .wrap_err("Failed to insert paste credentials")?;
        }

        if let Some(recipient) = &request.recipient {
            recipient::ActiveModel {
                paste_uid: Set(uid.clone()),
                recipient_kid: Set(recipient.recipient_kid.to_vec()),
                ephemeral_pub: Set(recipient.ephemeral_pub.to_vec()),
                nonce: Set(recipient.nonce.to_vec()),
                sealed_cek: Set(recipient.sealed_cek.to_vec()),
                xwing_ciphertext: Set(request.xwing_ciphertext.clone()),
            }
            .insert(&txn)
            .await
            .wrap_err("Failed to insert recipient envelope")?;

            let listing = PasteInboxListing {
                id: id.to_owned(),
                data_type: DataType::Bundle,
                filename: None,
                created_at: epoch_secs(),
            };
            recipient_inbox::ActiveModel {
                recipient_kid: Set(recipient.recipient_kid.to_vec()),
                paste_uid: Set(uid.clone()),
                listing: Set(encode(&listing)),
            }
            .insert(&txn)
            .await
            .wrap_err("Failed to insert recipient inbox listing")?;
        }

        txn.commit().await.wrap_err("Failed to commit paste")?;
        self.increment_stat("pastes_all_time").await;
        self.increment_stat(&day_key("pastes_day")).await;
        Ok(Some(uid))
    }

    pub async fn append_chunk(
        &self,
        uid: &str,
        chunk_index: u32,
        data: &[u8],
    ) -> Result<(), AppendChunkError> {
        let store = self.clone();
        let uid = uid.to_owned();
        let data = data.to_vec();
        tokio::spawn(async move { store.append_chunk_locked(&uid, chunk_index, &data).await })
            .await
            .map_err(|_| AppendChunkError::Storage)?
    }

    async fn append_chunk_locked(
        &self,
        uid: &str,
        chunk_index: u32,
        data: &[u8],
    ) -> Result<(), AppendChunkError> {
        let _guard = self.mutation_lock.lock().await;
        let Some(model) = self.paste_by_uid_raw(uid).await else {
            return Err(AppendChunkError::NotFound);
        };
        if !is_active(&model) {
            return Err(AppendChunkError::NotFound);
        }
        if !can_append(&model) {
            return Err(AppendChunkError::NotUploading);
        }
        if data.is_empty() || data.len() > mitsuzo_types::UPLOAD_CHUNK_SIZE {
            return Err(AppendChunkError::PayloadTooLarge);
        }
        let offset = u64::from(chunk_index) * mitsuzo_types::UPLOAD_CHUNK_SIZE as u64;
        let max_len = max_cipher_len(&model);
        if offset >= max_len || offset.saturating_add(data.len() as u64) > max_len {
            return Err(AppendChunkError::PayloadTooLarge);
        }

        let rows = chunk::Entity::find()
            .filter(chunk::Column::PasteUid.eq(uid.to_owned()))
            .all(&self.db)
            .await
            .map_err(|_| AppendChunkError::Storage)?;
        let existing = rows
            .iter()
            .find(|row| row.chunk_index == chunk_index as i32);
        if let Some(len) = existing.and_then(|row| row.chunk_len) {
            if len != data.len() as i32 {
                return Err(AppendChunkError::Conflict);
            }
            let mut file = tokio::fs::File::open(content_path(&self.files_dir, uid))
                .await
                .map_err(|_| AppendChunkError::Storage)?;
            use tokio::io::{AsyncReadExt, AsyncSeekExt};
            file.seek(SeekFrom::Start(offset))
                .await
                .map_err(|_| AppendChunkError::Storage)?;
            let mut original = vec![0; data.len()];
            file.read_exact(&mut original)
                .await
                .map_err(|_| AppendChunkError::Storage)?;
            return if original == data {
                Ok(())
            } else {
                Err(AppendChunkError::Conflict)
            };
        }
        let is_full = data.len() == mitsuzo_types::UPLOAD_CHUNK_SIZE;
        for row in &rows {
            let existing_len = row.chunk_len;
            if row.chunk_index < chunk_index as i32
                && existing_len.is_some_and(|len| len < mitsuzo_types::UPLOAD_CHUNK_SIZE as i32)
            {
                return Err(AppendChunkError::Conflict);
            }
            if row.chunk_index > chunk_index as i32 && !is_full {
                return Err(AppendChunkError::Conflict);
            }
        }

        let files_dir = self.files_dir.clone();
        let uid_owned = uid.to_owned();
        let data_owned = data.to_vec();
        let chunk_len = data.len() as i32;
        let is_last = !rows.iter().any(|row| row.chunk_index > chunk_index as i32);
        tokio::task::spawn_blocking(move || {
            write_chunk_file(&files_dir, &uid_owned, chunk_index, &data_owned, is_last)
        })
        .await
        .map_err(|_| AppendChunkError::Storage)?
        .map_err(|_| AppendChunkError::Storage)?;

        let txn = self
            .db
            .begin()
            .await
            .map_err(|_| AppendChunkError::Storage)?;
        if existing.is_some() {
            chunk::Entity::update_many()
                .col_expr(chunk::Column::ChunkLen, Expr::value(chunk_len))
                .filter(chunk::Column::PasteUid.eq(uid.to_owned()))
                .filter(chunk::Column::ChunkIndex.eq(chunk_index as i32))
                .exec(&txn)
                .await
                .map_err(|_| AppendChunkError::Storage)?;
            txn.commit().await.map_err(|_| AppendChunkError::Storage)?;
            return Ok(());
        }
        chunk::ActiveModel {
            paste_uid: Set(uid.to_owned()),
            chunk_index: Set(chunk_index as i32),
            chunk_len: Set(Some(chunk_len)),
        }
        .insert(&txn)
        .await
        .map_err(|_| AppendChunkError::Storage)?;
        let updated = paste::Entity::update_many()
            .col_expr(
                paste::Column::ReceivedChunks,
                Expr::col(paste::Column::ReceivedChunks).add(1),
            )
            .filter(paste::Column::Uid.eq(uid.to_owned()))
            .col_expr(paste::Column::State, Expr::value("uploading"))
            .filter(paste::Column::State.eq(model.state))
            .exec(&txn)
            .await
            .map_err(|_| AppendChunkError::Storage)?;
        if updated.rows_affected != 1 {
            return Err(AppendChunkError::NotUploading);
        }
        txn.commit().await.map_err(|_| AppendChunkError::Storage)?;
        Ok(())
    }

    pub async fn get_received_chunks(&self, uid: &str) -> u32 {
        self.paste_by_uid_raw(uid)
            .await
            .filter(is_active)
            .map(|m| std::cmp::max(m.received_chunks, 0) as u32)
            .unwrap_or(0)
    }

    async fn upload_is_complete_locked(&self, model: &paste::Model) -> bool {
        let path = content_path(&self.files_dir, &model.uid);
        let Ok(file_len) = std::fs::metadata(path).map(|metadata| metadata.len()) else {
            return false;
        };
        let Ok(rows) = chunk::Entity::find()
            .filter(chunk::Column::PasteUid.eq(model.uid.clone()))
            .all(&self.db)
            .await
        else {
            return false;
        };
        upload_is_complete(model, file_len, rows)
    }

    pub async fn upload_is_complete(
        &self,
        uid: &str,
        _encrypted_chunks: u32,
        _blake3: bool,
    ) -> bool {
        let Some(model) = self.paste_by_uid_raw(uid).await.filter(is_active) else {
            return false;
        };
        self.upload_is_complete_locked(&model).await
    }

    pub async fn finalize_paste(&self, uid: &str) -> eyre::Result<FinalizeOutcome> {
        let store = self.clone();
        let uid = uid.to_owned();
        tokio::spawn(async move {
            let _guard = store.mutation_lock.lock().await;
            let Some(model) = store.paste_by_uid_raw(&uid).await else {
                return Ok(FinalizeOutcome::NotFound);
            };
            if !is_active(&model) {
                return Ok(FinalizeOutcome::NotFound);
            }
            if model.state == paste::PasteState::Finalized {
                return Ok(FinalizeOutcome::Finalized);
            }
            if !can_append(&model) {
                return Ok(FinalizeOutcome::NotFound);
            }
            if !store.upload_is_complete_locked(&model).await {
                return Ok(FinalizeOutcome::Incomplete);
            }
            let updated = paste::Entity::update_many()
                .col_expr(paste::Column::State, Expr::value("finalized"))
                .filter(paste::Column::Uid.eq(uid.clone()))
                .filter(paste::Column::State.eq(model.state))
                .exec(&store.db)
                .await
                .wrap_err("Failed to finalize paste")?;
            if updated.rows_affected == 1 {
                Ok(FinalizeOutcome::Finalized)
            } else {
                let current = store.paste_by_uid_raw(&uid).await;
                if current.is_some_and(|m| m.state == paste::PasteState::Finalized && is_active(&m))
                {
                    Ok(FinalizeOutcome::Finalized)
                } else {
                    Ok(FinalizeOutcome::NotFound)
                }
            }
        })
        .await
        .map_err(|e| eyre!("finalize task failed: {e}"))?
    }

    pub async fn cancel_upload(&self, uid: &str) -> eyre::Result<DeleteUploadOutcome> {
        let store = self.clone();
        let uid = uid.to_owned();
        tokio::spawn(async move {
            let _guard = store.mutation_lock.lock().await;
            let Some(model) = store.paste_by_uid_raw(&uid).await else {
                return Ok(DeleteUploadOutcome::NotFound);
            };
            if !is_active(&model) {
                return Ok(DeleteUploadOutcome::NotFound);
            }
            if model.state != paste::PasteState::Uploading {
                return Ok(DeleteUploadOutcome::NotUploading);
            }
            let marked = store
                .begin_deleting_and_purge_locked(&uid, Some(paste::PasteState::Uploading))
                .await?;
            if marked {
                Ok(DeleteUploadOutcome::Deleted)
            } else {
                let current = store.paste_by_uid_raw(&uid).await;
                match current {
                    None => Ok(DeleteUploadOutcome::NotFound),
                    Some(m) if m.state == paste::PasteState::Finalized => {
                        Ok(DeleteUploadOutcome::NotUploading)
                    }
                    Some(m) if m.state == paste::PasteState::Deleting => {
                        Ok(DeleteUploadOutcome::Deleted)
                    }
                    Some(_) => Ok(DeleteUploadOutcome::NotUploading),
                }
            }
        })
        .await
        .map_err(|e| eyre!("cancel task failed: {e}"))?
    }

    pub async fn get_password_hash(&self, uid: &str) -> Option<Vec<u8>> {
        let model = self.paste_by_uid_raw(uid).await.filter(is_active)?;
        let _ = model;
        credential::Entity::find_by_id(uid.to_owned())
            .one(&self.db)
            .await
            .ok()
            .flatten()?
            .password_hash
    }

    /// Return the salt for an active password paste.
    pub async fn get_salt(&self, uid: &str) -> Option<Vec<u8>> {
        let _ = self.paste_by_uid_raw(uid).await.filter(is_active)?;
        let row = credential::Entity::find_by_id(uid.to_owned())
            .one(&self.db)
            .await
            .ok()
            .flatten()?;
        row.salt
    }

    pub async fn change_password(
        &self,
        uid: &str,
        old_password_hash: &[u8; 32],
        salt: &[u8; 16],
        password_hash: &[u8; 32],
        key: &mitsuzo_types::KeyEnvelope,
    ) -> eyre::Result<ChangePasswordOutcome> {
        let store = self.clone();
        let uid = uid.to_owned();
        let old_hash = old_password_hash.to_vec();
        let new_salt = salt.to_vec();
        let new_hash = password_hash.to_vec();
        let key = key.clone();
        tokio::spawn(async move {
            let _guard = store.mutation_lock.lock().await;
            let Some(model) = store.paste_by_uid_raw(&uid).await else {
                return Ok(ChangePasswordOutcome::NotFound);
            };
            if !is_active(&model) || !is_downloadable(&model) {
                return Ok(ChangePasswordOutcome::NotFound);
            }
            #[cfg(test)]
            if FORCE_CREDENTIAL_UPDATE_FAILURE.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(eyre!("injected credential update failure"));
            }
            let updated = credential::Entity::update_many()
                .col_expr(credential::Column::Salt, Expr::value(Some(new_salt)))
                .col_expr(
                    credential::Column::PasswordHash,
                    Expr::value(Some(new_hash)),
                )
                .col_expr(
                    credential::Column::WrapNonce,
                    Expr::value(Some(key.wrap_nonce.to_vec())),
                )
                .col_expr(
                    credential::Column::WrappedKey,
                    Expr::value(Some(key.wrapped_key.to_vec())),
                )
                .filter(credential::Column::PasteUid.eq(uid.clone()))
                .filter(credential::Column::PasswordHash.eq(old_hash))
                .exec(&store.db)
                .await
                .wrap_err("Failed to update paste credentials")?;
            if updated.rows_affected == 1 {
                Ok(ChangePasswordOutcome::Updated)
            } else {
                let exists = credential::Entity::find_by_id(uid.clone())
                    .one(&store.db)
                    .await
                    .wrap_err("Failed to inspect paste credentials")?
                    .is_some();
                if exists {
                    Ok(ChangePasswordOutcome::Stale)
                } else {
                    Ok(ChangePasswordOutcome::NotFound)
                }
            }
        })
        .await
        .map_err(|e| eyre!("password change task failed: {e}"))?
    }

    pub async fn decrement_try_count(&self, uid: &str) -> eyre::Result<()> {
        let result = paste::Entity::update_many()
            .col_expr(
                paste::Column::TryCount,
                Expr::col(paste::Column::TryCount).sub(1),
            )
            .filter(paste::Column::Uid.eq(uid.to_owned()))
            .filter(paste::Column::TryCount.gt(0))
            .exec(&self.db)
            .await
            .wrap_err("Failed to decrement paste try count")?;

        if result.rows_affected > 0
            && self
                .paste_by_uid_raw(uid)
                .await
                .is_some_and(|model| model.try_count <= 0)
        {
            self.delete_paste_by_uid(uid).await?;
        }
        Ok(())
    }

    /// Mark a paste as deleting, remove its files, then delete its rows in one
    /// database transaction. If any step fails, the tombstone row remains so
    /// cleanup can retry and no endpoint can serve the paste in the meantime.
    async fn begin_deleting_and_purge_locked(
        &self,
        uid: &str,
        expected_state: Option<paste::PasteState>,
    ) -> eyre::Result<bool> {
        let Some(model) = self.paste_by_uid_raw(uid).await else {
            return Ok(false);
        };
        if model.state != paste::PasteState::Deleting {
            let mut update = paste::Entity::update_many()
                .col_expr(paste::Column::State, Expr::value("deleting"))
                .filter(paste::Column::Uid.eq(uid.to_owned()))
                .filter(paste::Column::State.ne(paste::PasteState::Deleting));
            if let Some(expected) = expected_state {
                update = update.filter(paste::Column::State.eq(expected));
            }
            let updated = update
                .exec(&self.db)
                .await
                .wrap_err("Failed to mark paste as deleting")?;
            if updated.rows_affected == 0 {
                return Ok(false);
            }
        }
        self.purge_tombstoned_locked(uid).await?;
        Ok(true)
    }

    async fn purge_tombstoned_locked(&self, uid: &str) -> eyre::Result<()> {
        let mut first_error: Option<eyre::Report> = None;
        let mut remove_path = |path: PathBuf| match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                if first_error.is_none() {
                    first_error = Some(eyre!("Failed to remove {}: {}", path.display(), error));
                }
            }
        };
        remove_path(content_path(&self.files_dir, uid));
        remove_path(nonce_path(&self.files_dir, uid));
        let temp_prefix = format!("{uid}.");
        if let Ok(entries) = std::fs::read_dir(&self.files_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name) = name.to_str() else {
                    continue;
                };
                if name.starts_with(&temp_prefix) && name.ends_with(".tmp") {
                    remove_path(entry.path());
                }
            }
        } else if let Err(error) = std::fs::read_dir(&self.files_dir) {
            first_error.get_or_insert_with(|| {
                eyre!(
                    "Failed to inspect files directory {}: {}",
                    self.files_dir.display(),
                    error
                )
            });
        }
        if let Some(error) = first_error {
            return Err(error);
        }

        let txn = self
            .db
            .begin()
            .await
            .wrap_err("Failed to begin paste deletion transaction")?;
        credential::Entity::delete_many()
            .filter(credential::Column::PasteUid.eq(uid.to_owned()))
            .exec(&txn)
            .await
            .wrap_err("Failed to delete paste credentials")?;
        recipient::Entity::delete_many()
            .filter(recipient::Column::PasteUid.eq(uid.to_owned()))
            .exec(&txn)
            .await
            .wrap_err("Failed to delete recipient envelope")?;
        multi_recipient::Entity::delete_many()
            .filter(multi_recipient::Column::PasteUid.eq(uid.to_owned()))
            .exec(&txn)
            .await
            .wrap_err("Failed to delete multi-recipient envelopes")?;
        chunk::Entity::delete_many()
            .filter(chunk::Column::PasteUid.eq(uid.to_owned()))
            .exec(&txn)
            .await
            .wrap_err("Failed to delete paste chunks")?;
        recipient_inbox::Entity::delete_many()
            .filter(recipient_inbox::Column::PasteUid.eq(uid.to_owned()))
            .exec(&txn)
            .await
            .wrap_err("Failed to delete recipient inbox rows")?;
        paste::Entity::delete_many()
            .filter(paste::Column::Uid.eq(uid.to_owned()))
            .exec(&txn)
            .await
            .wrap_err("Failed to delete paste")?;
        txn.commit()
            .await
            .wrap_err("Failed to commit paste deletion")?;
        Ok(())
    }

    pub async fn delete_paste_by_uid(&self, uid: &str) -> eyre::Result<()> {
        let store = self.clone();
        let uid = uid.to_owned();
        tokio::spawn(async move {
            let _guard = store.mutation_lock.lock().await;
            if store.paste_by_uid_raw(&uid).await.is_some() {
                store.begin_deleting_and_purge_locked(&uid, None).await?;
            }
            Ok(())
        })
        .await
        .map_err(|e| eyre!("delete task failed: {e}"))?
    }

    pub async fn delete_paste(&self, id: &str) -> eyre::Result<()> {
        let uid = self.resolve_paste(id).await.map(|model| model.uid);
        if let Some(uid) = uid {
            self.delete_paste_by_uid(&uid).await?;
        }
        Ok(())
    }

    pub async fn get_burn_receipt_hash(&self, uid: &str) -> Option<Vec<u8>> {
        let model = self.paste_by_uid_raw(uid).await.filter(is_active)?;
        Some(model.burn_receipt_hash)
    }

    /// SHA-256 of the per-paste upload token, used to authenticate chunk
    /// uploads and completion. `None` for legacy pastes without a token.
    pub async fn get_upload_token_hash(&self, uid: &str) -> Option<Vec<u8>> {
        let model = self.paste_by_uid_raw(uid).await.filter(is_active)?;
        model.upload_token_hash
    }

    pub async fn mark_burned(&self, uid: &str) -> bool {
        let store = self.clone();
        let uid = uid.to_owned();
        tokio::spawn(async move {
            let _guard = store.mutation_lock.lock().await;
            let updated = paste::Entity::update_many()
                .col_expr(paste::Column::Burned, Expr::value(true))
                .filter(paste::Column::Uid.eq(uid))
                .filter(paste::Column::Burned.eq(false))
                .filter(paste::Column::State.ne(paste::PasteState::Deleting))
                .exec(&store.db)
                .await;
            updated.is_ok_and(|result| result.rows_affected == 1)
        })
        .await
        .unwrap_or(false)
    }

    pub async fn burn_paste(&self, uid: &str) -> eyre::Result<BurnOutcome> {
        let store = self.clone();
        let uid = uid.to_owned();
        tokio::spawn(async move {
            let _guard = store.mutation_lock.lock().await;
            let Some(model) = store.paste_by_uid_raw(&uid).await else {
                return Ok(BurnOutcome::NotFound);
            };
            if model.state == paste::PasteState::Deleting || model.burned {
                return Ok(BurnOutcome::AlreadyGone);
            }
            if !is_active(&model) || !is_downloadable(&model) || !model.burn_after_read {
                return Ok(BurnOutcome::NotFound);
            }
            let updated = paste::Entity::update_many()
                .col_expr(paste::Column::Burned, Expr::value(true))
                .col_expr(paste::Column::State, Expr::value("deleting"))
                .filter(paste::Column::Uid.eq(uid.clone()))
                .filter(paste::Column::Burned.eq(false))
                .filter(paste::Column::State.eq(model.state))
                .exec(&store.db)
                .await
                .wrap_err("Failed to mark paste burned")?;
            if updated.rows_affected != 1 {
                return Ok(BurnOutcome::AlreadyGone);
            }
            store.purge_tombstoned_locked(&uid).await?;
            Ok(BurnOutcome::Burned)
        })
        .await
        .map_err(|e| eyre!("burn task failed: {e}"))?
    }

    pub async fn cleanup_expired(&self) -> usize {
        let current = epoch_secs() as i64;
        let condition = Condition::any()
            .add(
                paste::Column::ExpirationTimestamp
                    .gt(0)
                    .and(paste::Column::ExpirationTimestamp.lte(current)),
            )
            .add(paste::Column::State.eq(paste::PasteState::Deleting));
        let candidates = paste::Entity::find()
            .filter(condition)
            .all(&self.db)
            .await
            .unwrap_or_default();

        let _lock = self.mutation_lock.lock().await;
        let mut deleted = 0;
        for candidate in candidates {
            let Some(model) = self.paste_by_uid_raw(&candidate.uid).await else {
                continue;
            };
            let expired =
                model.expiration_timestamp > 0 && model.expiration_timestamp <= epoch_secs() as i64;
            if model.state != paste::PasteState::Deleting && !expired {
                continue;
            }
            let result = if model.state == paste::PasteState::Deleting {
                self.purge_tombstoned_locked(&model.uid)
                    .await
                    .map(|()| true)
            } else {
                let updated = paste::Entity::update_many()
                    .col_expr(paste::Column::State, Expr::value("deleting"))
                    .filter(paste::Column::Uid.eq(model.uid.clone()))
                    .filter(paste::Column::State.ne(paste::PasteState::Deleting))
                    .filter(paste::Column::ExpirationTimestamp.gt(0))
                    .filter(paste::Column::ExpirationTimestamp.lte(epoch_secs() as i64))
                    .exec(&self.db)
                    .await;
                match updated {
                    Ok(result) if result.rows_affected == 1 => self
                        .purge_tombstoned_locked(&model.uid)
                        .await
                        .map(|()| true),
                    Ok(_) => Ok(false),
                    Err(error) => Err(error.into()),
                }
            };
            match result {
                Ok(true) => deleted += 1,
                Ok(false) => {}
                Err(error) => tracing::warn!(
                    uid = %model.uid,
                    %error,
                    "failed to delete expired paste; tombstone retained for retry"
                ),
            }
        }
        deleted
    }

    pub async fn has_pending_deletions(&self) -> bool {
        paste::Entity::find()
            .filter(paste::Column::State.eq(paste::PasteState::Deleting))
            .one(&self.db)
            .await
            .ok()
            .flatten()
            .is_some()
    }

    pub async fn get_content_path(&self, uid: &str) -> Option<PathBuf> {
        let _ = self.paste_by_uid_raw(uid).await.filter(is_active)?;
        let path = content_path(&self.files_dir, uid);
        path.exists().then_some(path)
    }

    pub(crate) async fn open_finalized_content(
        &self,
        uid: &str,
        password_binding: Option<[u8; 32]>,
    ) -> Result<DownloadContent, OpenContentError> {
        let _guard = self.mutation_lock.lock().await;
        let model = self
            .paste_by_uid_raw(uid)
            .await
            .filter(|model| is_active(model) && is_downloadable(model))
            .ok_or(OpenContentError::NotFound)?;
        let key = if let Some(binding) = password_binding {
            let credential = credential::Entity::find_by_id(uid.to_owned())
                .one(&self.db)
                .await
                .map_err(|_| OpenContentError::Storage)?
                .ok_or(OpenContentError::NotFound)?;
            let current = credential.password_hash.ok_or(OpenContentError::NotFound)?;
            if !constant_time_eq(&binding, &mitsuzo_core::sha256_digest(&current)) {
                return Err(OpenContentError::Unauthorized);
            }
            match (credential.wrap_nonce, credential.wrapped_key) {
                (Some(nonce), Some(key)) => Some(KeyEnvelope {
                    wrap_nonce: nonce.try_into().map_err(|_| OpenContentError::Storage)?,
                    wrapped_key: key.try_into().map_err(|_| OpenContentError::Storage)?,
                }),
                (None, None) => None,
                _ => return Err(OpenContentError::Storage),
            }
        } else {
            None
        };
        let file = tokio::fs::File::open(content_path(&self.files_dir, uid))
            .await
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::NotFound => OpenContentError::NotFound,
                _ => OpenContentError::Storage,
            })?;
        let mut len = file
            .metadata()
            .await
            .map_err(|_| OpenContentError::Storage)?
            .len();
        if model.state == paste::PasteState::LegacyReady {
            let chunks = chunk::Entity::find()
                .filter(chunk::Column::PasteUid.eq(uid.to_owned()))
                .all(&self.db)
                .await
                .map_err(|_| OpenContentError::Storage)?;
            let recorded = chunks
                .iter()
                .map(|chunk| u64::try_from(chunk.chunk_len.unwrap_or(0)).unwrap_or(0))
                .sum();
            len = std::cmp::min(len, recorded);
        }
        Ok(DownloadContent { file, len, key })
    }

    pub async fn id_available(&self, id: &str) -> bool {
        self.paste_by_public_id_raw(id).await.is_none()
    }

    pub async fn get_recipient_envelope(&self, uid: &str) -> Option<RecipientEnvelope> {
        let _ = self.paste_by_uid_raw(uid).await.filter(is_active)?;
        let row = recipient::Entity::find_by_id(uid.to_owned())
            .one(&self.db)
            .await
            .ok()
            .flatten()?;
        Some(RecipientEnvelope {
            recipient_kid: arr32(&row.recipient_kid)?,
            ephemeral_pub: arr32(&row.ephemeral_pub)?,
            nonce: row.nonce.try_into().ok()?,
            sealed_cek: row.sealed_cek.try_into().ok()?,
        })
    }

    pub async fn get_xwing_ciphertext(&self, uid: &str) -> Option<Vec<u8>> {
        let _ = self.paste_by_uid_raw(uid).await.filter(is_active)?;
        recipient::Entity::find_by_id(uid.to_owned())
            .one(&self.db)
            .await
            .ok()
            .flatten()?
            .xwing_ciphertext
    }

    pub async fn has_multi_recipients(&self, uid: &str) -> bool {
        multi_recipient::Entity::find()
            .filter(multi_recipient::Column::PasteUid.eq(uid.to_owned()))
            .one(&self.db)
            .await
            .ok()
            .flatten()
            .is_some()
    }

    pub async fn get_multi_recipient(
        &self,
        uid: &str,
        kid_query: &[u8],
    ) -> Option<MultiRecipientRecord> {
        let _ = self.paste_by_uid_raw(uid).await.filter(is_active)?;
        let rows = multi_recipient::Entity::find()
            .filter(multi_recipient::Column::PasteUid.eq(uid.to_owned()))
            .all(&self.db)
            .await
            .ok()?;
        rows.into_iter().find_map(|row| {
            let kid = arr32(&row.recipient_kid)?;
            if !kid_query_matches(&kid, kid_query) {
                return None;
            }
            Some(MultiRecipientRecord {
                envelope: RecipientEnvelope {
                    recipient_kid: kid,
                    ephemeral_pub: arr32(&row.ephemeral_pub)?,
                    nonce: row.nonce.try_into().ok()?,
                    sealed_cek: row.sealed_cek.try_into().ok()?,
                },
                recipient_pub: arr32(&row.recipient_pub)?,
                xwing_ciphertext: row.xwing_ciphertext,
            })
        })
    }

    /// Non-expired finalized recipient-mode pastes addressed to an account.
    pub async fn list_recipient_pastes(&self, kid: &[u8; 32]) -> Vec<PasteInboxListing> {
        let rows = recipient_inbox::Entity::find()
            .filter(recipient_inbox::Column::RecipientKid.eq(kid.to_vec()))
            .all(&self.db)
            .await
            .unwrap_or_default();

        let mut listings = Vec::new();
        for row in rows {
            let Ok(listing) = decode::<PasteInboxListing>(&row.listing) else {
                continue;
            };
            if self
                .paste_by_uid_raw(&row.paste_uid)
                .await
                .is_some_and(|model| is_active(&model) && is_downloadable(&model))
            {
                listings.push(listing);
            }
        }
        listings
    }

    pub async fn get_nonce(&self, uid: &str) -> Option<Vec<u8>> {
        let model = self.paste_by_uid_raw(uid).await.filter(is_active)?;
        model
            .content_nonce
            .or_else(|| std::fs::read(nonce_path(&self.files_dir, uid)).ok())
    }

    pub async fn increment_success(&self) {
        self.increment_stat("success_all_time").await;
        self.increment_stat(&day_key("success_day")).await;
    }

    pub async fn increment_fail(&self) {
        self.increment_stat("fail_all_time").await;
        self.increment_stat(&day_key("fail_day")).await;
    }

    async fn increment_stat(&self, key: &str) {
        let insert = stat::Entity::insert(stat::ActiveModel {
            key: Set(key.to_owned()),
            value: Set(1),
        })
        .on_conflict(
            OnConflict::column(stat::Column::Key)
                .value(stat::Column::Value, Expr::col(stat::Column::Value).add(1))
                .to_owned(),
        )
        .exec(&self.db)
        .await;
        if let Err(error) = insert {
            tracing::warn!(key, %error, "failed to update request stat");
        }
    }

    async fn read_stat(&self, key: &str) -> u64 {
        stat::Entity::find_by_id(key.to_owned())
            .one(&self.db)
            .await
            .ok()
            .flatten()
            .map(|m| std::cmp::max(m.value, 0) as u64)
            .unwrap_or(0)
    }

    pub async fn get_pastes_all_time(&self) -> u64 {
        self.read_stat("pastes_all_time").await
    }

    pub async fn get_pastes_daily(&self) -> u64 {
        self.read_stat(&day_key("pastes_day")).await
    }

    pub async fn get_success_all_time(&self) -> u64 {
        self.read_stat("success_all_time").await
    }

    pub async fn get_success_daily(&self) -> u64 {
        self.read_stat(&day_key("success_day")).await
    }

    pub async fn get_fail_all_time(&self) -> u64 {
        self.read_stat("fail_all_time").await
    }

    pub async fn get_fail_daily(&self) -> u64 {
        self.read_stat(&day_key("fail_day")).await
    }

    /// Insert an already-verified account without ever overwriting an existing
    /// row. Used for seeding and legacy-compatible imports.
    pub async fn put_account(&self, record: &AccountRecord) -> eyre::Result<()> {
        let result = account::Entity::insert(account::ActiveModel {
            kid: Set(record.kid.to_vec()),
            pubkey: Set(record.pubkey.to_vec()),
            name: Set(record.name.clone()),
            created_at: Set(record.created_at as i64),
            xwing_pubkey: Set(record.xwing_pubkey.clone()),
            verified: Set(true),
            revision: Set(0),
        })
        .on_conflict(
            OnConflict::column(account::Column::Kid)
                .do_nothing()
                .to_owned(),
        )
        .exec(&self.db)
        .await;
        if result.is_ok() {
            return Ok(());
        }
        if account::Entity::find_by_id(record.kid.to_vec())
            .one(&self.db)
            .await
            .wrap_err("Failed to inspect existing account")?
            .is_some()
        {
            return Ok(());
        }
        result.wrap_err("Failed to insert account")?;
        Ok(())
    }

    pub async fn register_pending_account(
        &self,
        record: &AccountRecord,
    ) -> eyre::Result<RegistrationOutcome> {
        let store = self.clone();
        let record = record.clone();
        tokio::spawn(async move {
            let _guard = store.mutation_lock.lock().await;
            if let Some(existing) = account::Entity::find_by_id(record.kid.to_vec())
                .one(&store.db)
                .await
                .wrap_err("Failed to inspect account")?
            {
                if existing.verified {
                    let Some(existing) = account_from_model(&existing) else {
                        return Ok(RegistrationOutcome::Conflict);
                    };
                    if constant_time_eq(&existing.pubkey, &record.pubkey)
                        && existing.xwing_pubkey.as_deref() == record.xwing_pubkey.as_deref()
                    {
                        return Ok(RegistrationOutcome::Existing(existing));
                    }
                    return Ok(RegistrationOutcome::Conflict);
                }
                if existing.pubkey == record.pubkey && existing.xwing_pubkey == record.xwing_pubkey
                {
                    return Ok(account_from_model(&existing)
                        .map_or(RegistrationOutcome::Conflict, RegistrationOutcome::Pending));
                }
                let updated = account::Entity::update_many()
                    .col_expr(account::Column::Pubkey, Expr::value(record.pubkey.to_vec()))
                    .col_expr(account::Column::Name, Expr::value(record.name.clone()))
                    .col_expr(
                        account::Column::CreatedAt,
                        Expr::value(record.created_at as i64),
                    )
                    .col_expr(
                        account::Column::XwingPubkey,
                        Expr::value(record.xwing_pubkey.clone()),
                    )
                    .filter(account::Column::Kid.eq(record.kid.to_vec()))
                    .col_expr(
                        account::Column::Revision,
                        Expr::value(existing.revision + 1),
                    )
                    .filter(account::Column::Verified.eq(false))
                    .filter(account::Column::Revision.eq(existing.revision))
                    .exec(&store.db)
                    .await
                    .wrap_err("Failed to update pending account")?;
                if updated.rows_affected == 1 {
                    return Ok(RegistrationOutcome::Pending(record));
                }
                return Ok(RegistrationOutcome::Conflict);
            }
            let inserted = account::Entity::insert(account::ActiveModel {
                kid: Set(record.kid.to_vec()),
                pubkey: Set(record.pubkey.to_vec()),
                name: Set(record.name.clone()),
                created_at: Set(record.created_at as i64),
                xwing_pubkey: Set(record.xwing_pubkey.clone()),
                verified: Set(false),
                revision: Set(0),
            })
            .exec(&store.db)
            .await;
            match inserted {
                Ok(_) => Ok(RegistrationOutcome::Pending(record)),
                Err(_) => {
                    let Some(existing) = account::Entity::find_by_id(record.kid.to_vec())
                        .one(&store.db)
                        .await
                        .ok()
                        .flatten()
                    else {
                        return Ok(RegistrationOutcome::Conflict);
                    };
                    if existing.verified
                        && let Some(existing) = account_from_model(&existing)
                        && constant_time_eq(&existing.pubkey, &record.pubkey)
                        && existing.xwing_pubkey.as_deref() == record.xwing_pubkey.as_deref()
                    {
                        return Ok(RegistrationOutcome::Existing(existing));
                    }
                    Ok(RegistrationOutcome::Conflict)
                }
            }
        })
        .await
        .map_err(|e| eyre!("account registration task failed: {e}"))?
    }

    pub async fn verify_account(
        &self,
        kid: &[u8; 32],
        pubkey: &[u8; 32],
        xwing_pubkey: &[u8],
        revision: i64,
    ) -> eyre::Result<bool> {
        let store = self.clone();
        let kid = *kid;
        let pubkey = *pubkey;
        let xwing_pubkey = xwing_pubkey.to_vec();
        tokio::spawn(async move {
            let _guard = store.mutation_lock.lock().await;
            let updated = account::Entity::update_many()
                .col_expr(account::Column::Verified, Expr::value(true))
                .col_expr(account::Column::Revision, Expr::value(revision + 1))
                .filter(account::Column::Revision.eq(revision))
                .filter(account::Column::Kid.eq(kid.to_vec()))
                .filter(account::Column::Verified.eq(false))
                .filter(account::Column::Pubkey.eq(pubkey.to_vec()))
                .filter(account::Column::XwingPubkey.eq(xwing_pubkey.clone()))
                .exec(&store.db)
                .await
                .wrap_err("Failed to verify account")?;
            if updated.rows_affected == 1 {
                return Ok(true);
            }
            let condition = Condition::all()
                .add(account::Column::Kid.eq(kid.to_vec()))
                .add(account::Column::Verified.eq(true))
                .add(account::Column::Revision.eq(revision));
            let Some(existing) = account::Entity::find()
                .filter(condition)
                .one(&store.db)
                .await
                .wrap_err("Failed to inspect account")?
            else {
                return Ok(false);
            };
            Ok(constant_time_eq(&existing.pubkey, &pubkey)
                && existing.xwing_pubkey.as_deref() == Some(xwing_pubkey.as_slice()))
        })
        .await
        .map_err(|e| eyre!("account verification task failed: {e}"))?
    }

    pub async fn rename_account(
        &self,
        kid: &[u8; 32],
        name: &str,
    ) -> eyre::Result<Option<AccountRecord>> {
        let store = self.clone();
        let kid = *kid;
        let name = name.to_owned();
        tokio::spawn(async move {
            let _guard = store.mutation_lock.lock().await;
            let updated = account::Entity::update_many()
                .col_expr(account::Column::Name, Expr::value(name))
                .filter(account::Column::Kid.eq(kid.to_vec()))
                .filter(account::Column::Verified.eq(true))
                .exec(&store.db)
                .await
                .wrap_err("Failed to rename account")?;
            if updated.rows_affected != 1 {
                return Ok(None);
            }
            let model = account::Entity::find_by_id(kid.to_vec())
                .one(&store.db)
                .await
                .wrap_err("Failed to load renamed account")?;
            Ok(model.and_then(|m| account_from_model(&m)))
        })
        .await
        .map_err(|e| eyre!("account rename task failed: {e}"))?
    }

    /// Look up a verified account by full 32-byte kid.
    pub async fn get_account_by_kid(&self, kid: &[u8; 32]) -> Option<AccountRecord> {
        let model = account::Entity::find_by_id(kid.to_vec())
            .one(&self.db)
            .await
            .ok()
            .flatten()?;
        if !model.verified {
            return None;
        }
        account_from_model(&model)
    }

    /// Look up an account by kid whether or not it has completed proof of
    /// possession. Used only by the challenge/verification flow.
    pub async fn get_account_by_kid_unverified(
        &self,
        kid: &[u8; 32],
    ) -> Option<(AccountRecord, i64)> {
        let model = account::Entity::find_by_id(kid.to_vec())
            .one(&self.db)
            .await
            .ok()
            .flatten()?;
        Some((account_from_model(&model)?, model.revision))
    }

    /// Look up a verified account by its 20-byte display prefix (first 20 bytes
    /// of the full SHA-256).
    pub async fn get_account_by_prefix(&self, prefix: &[u8; 20]) -> Option<AccountRecord> {
        let wanted = hex(prefix);
        let accounts = account::Entity::find().all(&self.db).await.ok()?;
        accounts.into_iter().find_map(|model| {
            if model.verified && hex(&model.kid).get(..40) == Some(wanted.as_str()) {
                account_from_model(&model)
            } else {
                None
            }
        })
    }

    /// Find an account for challenge issuance, including pending accounts.
    pub async fn get_account_by_prefix_unverified(
        &self,
        prefix: &[u8; 20],
    ) -> Option<(AccountRecord, i64)> {
        let wanted = hex(prefix);
        let accounts = account::Entity::find().all(&self.db).await.ok()?;
        accounts.into_iter().find_map(|model| {
            if hex(&model.kid).get(..40) == Some(wanted.as_str()) {
                Some((account_from_model(&model)?, model.revision))
            } else {
                None
            }
        })
    }

    /// SQLite commits synchronously, so there is nothing to flush explicitly.
    /// Kept for the shutdown path.
    pub fn flush(&self) -> eyre::Result<()> {
        Ok(())
    }

    /// Cheap readiness check: the database answers a query.
    pub async fn is_healthy(&self) -> bool {
        paste::Entity::find().one(&self.db).await.is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mitsuzo_types::{CreatePasteHeader, DataType, KeyEnvelope};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    async fn test_store(dir: &Path) -> DataStore {
        std::fs::create_dir_all(dir).expect("create test dir");
        DataStore::open(dir).await.expect("open store")
    }

    #[tokio::test]
    async fn concurrent_failed_attempts_decrement_atomically_and_burn_once() {
        let id_num = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mitsuzo-db-attempts-{}-{id_num}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let store = test_store(&dir).await;
        let header = CreatePasteHeader {
            nonce: [1; 12],
            salt: Some([2; 16]),
            password_hash: Some([3; 32]),
            key: Some(KeyEnvelope {
                wrap_nonce: [4; 12],
                wrapped_key: [5; 48],
            }),
            try_count: Some(5),
            ttl_seconds: None,
            data_type: DataType::Text,
            filename: None,
            content_type: None,
            total_chunks: 1,
            allow_download: true,
            burn_after_read: false,
            burn_receipt_hash: [6; 32],
            recipient: None,
            recipient_pub: None,
        };
        let uid = store
            .init_paste("atomic-attempts", &header, None, None, false, &[7; 32])
            .await
            .expect("insert test paste");
        assert!(
            store
                .init_paste("atomic-attempts", &header, None, None, false, &[8; 32])
                .await
                .is_err()
        );
        assert!(store.get_meta("atomic-attempts").await.is_some());

        let calls = 24;
        let barrier = Arc::new(tokio::sync::Barrier::new(calls));
        let mut tasks = Vec::with_capacity(calls);
        for _ in 0..calls {
            let store = store.clone();
            let barrier = barrier.clone();
            let uid = uid.clone();
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                store.decrement_try_count(&uid).await
            }));
        }
        for task in tasks {
            task.await
                .expect("attempt task")
                .expect("decrement succeeds");
        }
        assert!(store.get_meta("atomic-attempts").await.is_none());
        assert!(store.get_password_hash(&uid).await.is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn account_lookup_by_full_kid_and_prefix() {
        let dir = std::env::temp_dir().join(format!("mitsuzo-db-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = test_store(&dir).await;

        for i in 0u8..3 {
            let mut kid = [0u8; 32];
            kid[0] = i;
            store
                .put_account(&AccountRecord {
                    kid,
                    pubkey: [0x42; 32],
                    name: format!("user{}", i),
                    created_at: 0,
                    xwing_pubkey: None,
                })
                .await
                .expect("seed account");
        }

        let mut kid = [0u8; 32];
        kid[0] = 2;
        let by_full = store
            .get_account_by_kid(&kid)
            .await
            .expect("full-kid lookup");
        assert_eq!(by_full.name, "user2");

        let mut prefix = [0u8; 20];
        prefix[0] = 1;
        let by_prefix = store
            .get_account_by_prefix(&prefix)
            .await
            .expect("prefix lookup");
        assert_eq!(by_prefix.kid[0], 1);
        assert_eq!(by_prefix.name, "user1");

        let mut missing = [0u8; 20];
        missing[0] = 9;
        assert!(store.get_account_by_prefix(&missing).await.is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn refuses_legacy_sled_directory_with_guidance() {
        let dir = std::env::temp_dir().join(format!("mitsuzo-db-legacy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("db")).expect("create fake sled dir");

        let err = DataStore::open(&dir)
            .await
            .err()
            .expect("opening a legacy Sled directory should fail");
        let message = err.to_string();
        assert!(
            message.contains("legacy Sled"),
            "unexpected error: {message}"
        );
        assert!(
            message.contains("v0.13.2"),
            "should point at the migration release: {message}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn concurrent_chunk_retries_accept_only_the_bytes_that_won() {
        let id_num = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("mitsuzo-db-chunks-{}-{id_num}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = test_store(&dir).await;
        let header = CreatePasteHeader {
            nonce: [1; 12],
            salt: Some([2; 16]),
            password_hash: Some([3; 32]),
            key: Some(KeyEnvelope {
                wrap_nonce: [4; 12],
                wrapped_key: [5; 48],
            }),
            try_count: Some(5),
            ttl_seconds: Some(60),
            data_type: DataType::File,
            filename: None,
            content_type: None,
            total_chunks: 1,
            allow_download: true,
            burn_after_read: false,
            burn_receipt_hash: [0; 32],
            recipient: None,
            recipient_pub: None,
        };
        let uid = store
            .init_paste("duplicate-chunk", &header, None, None, false, &[7; 32])
            .await
            .unwrap();
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let mut tasks = Vec::new();
        for byte in [11u8, 22u8] {
            let store = store.clone();
            let barrier = barrier.clone();
            let uid = uid.clone();
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                (byte, store.append_chunk(&uid, 0, &[byte; 32]).await)
            }));
        }
        let outcomes = futures::future::join_all(tasks).await;
        let mut winner = None;
        for outcome in outcomes {
            let (byte, result) = outcome.unwrap();
            match result {
                Ok(()) => assert!(winner.replace(byte).is_none()),
                Err(AppendChunkError::Conflict) => {}
                Err(error) => panic!("unexpected upload error: {error:?}"),
            }
        }
        let winning_bytes = [winner.expect("one write succeeds"); 32];
        assert_eq!(store.get_received_chunks(&uid).await, 1);
        assert_eq!(
            std::fs::read(store.get_content_path(&uid).await.unwrap()).unwrap(),
            winning_bytes
        );
        store
            .append_chunk(&uid, 0, &winning_bytes)
            .await
            .expect("identical retry");
        assert_eq!(store.get_received_chunks(&uid).await, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
    fn test_header(
        total_chunks: u32,
        burn_after_read: bool,
        burn_receipt_hash: [u8; 32],
    ) -> CreatePasteHeader {
        CreatePasteHeader {
            nonce: [1; 12],
            salt: Some([2; 16]),
            password_hash: Some([3; 32]),
            key: Some(KeyEnvelope {
                wrap_nonce: [4; 12],
                wrapped_key: [5; 48],
            }),
            try_count: Some(5),
            ttl_seconds: Some(3600),
            data_type: DataType::Text,
            filename: None,
            content_type: None,
            total_chunks,
            allow_download: true,
            burn_after_read,
            burn_receipt_hash,
            recipient: None,
            recipient_pub: None,
        }
    }

    #[tokio::test]
    async fn paste_initialization_is_atomic_and_does_not_depend_on_a_nonce_file() {
        use sea_orm::{ConnectionTrait, PaginatorTrait};

        let dir = std::env::temp_dir().join(format!("mitsuzo-db-init-{}", Uuid::now_v7()));
        let store = test_store(&dir).await;
        let header = test_header(1, false, [0; 32]);
        store
            .db
            .execute_unprepared(
                "CREATE TRIGGER reject_test_nonce BEFORE INSERT ON pastes
             BEGIN SELECT RAISE(ABORT, 'fixture nonce storage failure'); END",
            )
            .await
            .unwrap();
        let err = store
            .create_paste(&header, None, None, false, &[4; 32])
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("fixture nonce storage failure"));
        assert_eq!(paste::Entity::find().count(&store.db).await.unwrap(), 0);
        store
            .db
            .execute_unprepared("DROP TRIGGER reject_test_nonce")
            .await
            .unwrap();
        store
            .db
            .execute_unprepared(
                "CREATE TRIGGER reject_test_credential BEFORE INSERT ON paste_credentials
             BEGIN SELECT RAISE(ABORT, 'fixture credential storage failure'); END",
            )
            .await
            .unwrap();
        let err = store
            .create_paste(&header, None, None, false, &[4; 32])
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("fixture credential storage failure"));
        assert_eq!(paste::Entity::find().count(&store.db).await.unwrap(), 0);
        store
            .db
            .execute_unprepared("DROP TRIGGER reject_test_credential")
            .await
            .unwrap();

        let id = store
            .create_paste(&header, None, None, false, &[4; 32])
            .await
            .unwrap();
        let uid = store.resolve_paste(&id).await.unwrap().uid;
        assert_eq!(store.get_nonce(&uid).await.unwrap(), header.nonce);
        assert!(!nonce_path(&dir.join("files"), &uid).exists());
        assert_eq!(
            credential::Entity::find().count(&store.db).await.unwrap(),
            1
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn account_promotion_rejects_an_earlier_revision_even_if_keys_match_again() {
        let dir = std::env::temp_dir().join(format!("mitsuzo-db-enrollment-{}", Uuid::now_v7()));
        let store = test_store(&dir).await;
        let owner = AccountRecord {
            kid: [10; 32],
            pubkey: [11; 32],
            name: "test".into(),
            created_at: 1,
            xwing_pubkey: Some(vec![12; 32]),
        };
        let mut replacement = owner.clone();
        replacement.pubkey = [13; 32];
        store.register_pending_account(&owner).await.unwrap();
        let (_, revision) = store
            .get_account_by_kid_unverified(&owner.kid)
            .await
            .unwrap();
        store.register_pending_account(&replacement).await.unwrap();
        store.register_pending_account(&owner).await.unwrap();
        let public_key = owner.xwing_pubkey.as_deref().unwrap();

        assert!(
            !store
                .verify_account(&owner.kid, &owner.pubkey, public_key, revision)
                .await
                .unwrap()
        );
        assert!(store.get_account_by_kid(&owner.kid).await.is_none());
        let (_, current_revision) = store
            .get_account_by_kid_unverified(&owner.kid)
            .await
            .unwrap();
        assert!(
            store
                .verify_account(&owner.kid, &owner.pubkey, public_key, current_revision)
                .await
                .unwrap()
        );
        assert!(
            !store
                .verify_account(&owner.kid, &owner.pubkey, public_key, current_revision)
                .await
                .unwrap()
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn paste_uid_is_uuid_v7_and_stale_uid_cannot_touch_reused_public_id() {
        use uuid::Uuid;

        let id_num = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("mitsuzo-db-aba-{}-{id_num}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = test_store(&dir).await;
        let header = test_header(1, false, [4; 32]);
        let uid1 = store
            .init_paste("123456", &header, None, None, false, &[7; 32])
            .await
            .expect("first paste");
        let parsed = Uuid::parse_str(&uid1).expect("uuid");
        assert_eq!(parsed.get_version_num(), 7);
        store
            .delete_paste_by_uid(&uid1)
            .await
            .expect("delete first");
        let uid2 = store
            .init_paste("123456", &header, None, None, false, &[8; 32])
            .await
            .expect("replacement paste");
        assert_ne!(uid1, uid2);

        assert!(!store.mark_burned(&uid1).await);
        assert_eq!(
            store.append_chunk(&uid1, 0, &[0; 32]).await,
            Err(AppendChunkError::NotFound)
        );
        let key = KeyEnvelope {
            wrap_nonce: [9; 12],
            wrapped_key: [10; 48],
        };
        let change = store
            .change_password(&uid1, &[3; 32], &[11; 16], &[12; 32], &key)
            .await
            .expect("stale change result");
        assert_eq!(change, ChangePasswordOutcome::NotFound);
        assert_eq!(
            store
                .resolve_paste("123456")
                .await
                .expect("replacement still active")
                .uid,
            uid2
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cleanup_revalidates_expiry_and_never_deletes_replacement_uid() {
        let id_num = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mitsuzo-db-cleanup-{}-{id_num}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let store = test_store(&dir).await;
        let header = test_header(1, false, [4; 32]);
        let uid1 = store
            .init_paste("123456", &header, None, None, false, &[7; 32])
            .await
            .expect("old paste");
        paste::Entity::update_many()
            .col_expr(paste::Column::ExpirationTimestamp, Expr::value(1i64))
            .filter(paste::Column::Uid.eq(uid1.clone()))
            .exec(&store.db)
            .await
            .expect("expire old paste");

        let guard = store.mutation_lock.lock().await;
        let cleanup_store = store.clone();
        let cleanup = tokio::spawn(async move { cleanup_store.cleanup_expired().await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        // Extend expiry while cleanup is waiting for its lock after taking the
        // stale candidate snapshot; revalidation must skip the row.
        paste::Entity::update_many()
            .col_expr(
                paste::Column::ExpirationTimestamp,
                Expr::value(9_999_999_999i64),
            )
            .filter(paste::Column::Uid.eq(uid1.clone()))
            .exec(&store.db)
            .await
            .expect("unexpire paste");
        drop(guard);
        cleanup.await.expect("cleanup task");
        assert!(store.resolve_paste("123456").await.is_some());

        // Now let cleanup take a snapshot of an expired uid, but replace the
        // row under the same public id before cleanup acquires its lock.
        paste::Entity::update_many()
            .col_expr(paste::Column::ExpirationTimestamp, Expr::value(1i64))
            .filter(paste::Column::Uid.eq(uid1.clone()))
            .exec(&store.db)
            .await
            .expect("expire again");
        let guard = store.mutation_lock.lock().await;
        let cleanup_store = store.clone();
        let cleanup = tokio::spawn(async move { cleanup_store.cleanup_expired().await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        paste::Entity::delete_by_id("123456")
            .exec(&store.db)
            .await
            .expect("delete old row");
        let uid2 = store
            .init_paste("123456", &header, None, None, false, &[8; 32])
            .await
            .expect("replacement");
        drop(guard);
        cleanup.await.expect("cleanup task");
        assert_eq!(
            store
                .resolve_paste("123456")
                .await
                .expect("replacement survives")
                .uid,
            uid2
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_chunk_write_keeps_lock_until_blocking_io_completes() {
        let id_num = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("mitsuzo-db-cancel-{}-{id_num}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = test_store(&dir).await;
        let header = test_header(1, false, [4; 32]);
        let uid = store
            .init_paste("123456", &header, None, None, false, &[7; 32])
            .await
            .expect("paste");
        WRITE_CHUNK_TEST_DELAY_MS.store(250, Ordering::SeqCst);
        let append_store = store.clone();
        let append_uid = uid.clone();
        let handle =
            tokio::spawn(
                async move { append_store.append_chunk(&append_uid, 0, &[0u8; 32]).await },
            );
        let temp_path = temp_chunk_path(&store.files_dir, &uid, 0);
        let mut saw_temp = false;
        for _ in 0..1_000 {
            if temp_path.exists() {
                saw_temp = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert!(saw_temp, "blocking write never started");
        handle.abort();
        let _ = handle.await;
        let lock_still_held =
            tokio::time::timeout(Duration::from_millis(20), store.mutation_lock.lock())
                .await
                .is_err();
        WRITE_CHUNK_TEST_DELAY_MS.store(0, Ordering::SeqCst);
        assert!(
            lock_still_held,
            "cancelled append released the lock while blocking IO was still running"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(store.get_received_chunks(&uid).await, 1);
        assert!(store.get_content_path(&uid).await.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn password_change_propagates_database_errors() {
        use sea_orm::sea_query::{Alias, Table};
        use sea_orm_migration::SchemaManager;

        let id_num = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mitsuzo-db-pwd-error-{}-{id_num}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let store = test_store(&dir).await;
        let header = test_header(1, false, [4; 32]);
        let uid = store
            .init_paste("123456", &header, None, None, false, &[7; 32])
            .await
            .expect("paste");
        store
            .append_chunk(&uid, 0, &[0u8; 32])
            .await
            .expect("chunk");
        assert_eq!(
            store.finalize_paste(&uid).await.expect("finalize"),
            FinalizeOutcome::Finalized
        );

        SchemaManager::new(&store.db)
            .drop_table(
                Table::drop()
                    .table(Alias::new("paste_credentials"))
                    .to_owned(),
            )
            .await
            .expect("drop credential table via SeaORM");
        let key = KeyEnvelope {
            wrap_nonce: [9; 12],
            wrapped_key: [10; 48],
        };
        let result = store
            .change_password(&uid, &[3; 32], &[11; 16], &[12; 32], &key)
            .await;
        assert!(result.is_err(), "database failure must be propagated");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn concurrent_stat_increments_are_not_lost() {
        let id_num = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("mitsuzo-db-stats-{}-{id_num}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = test_store(&dir).await;
        let workers = 40usize;
        let barrier = Arc::new(tokio::sync::Barrier::new(workers));
        let mut tasks = Vec::new();
        for _ in 0..workers {
            let store = store.clone();
            let barrier = barrier.clone();
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                store.increment_success().await;
            }));
        }
        for task in tasks {
            task.await.expect("stat task");
        }
        assert_eq!(store.get_success_all_time().await, workers as u64);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn put_account_never_overwrites_existing_auth_key() {
        let id_num = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mitsuzo-db-account-{}-{id_num}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let store = test_store(&dir).await;
        let record_a = AccountRecord {
            kid: [7; 32],
            pubkey: [8; 32],
            name: "alice".to_owned(),
            created_at: 1,
            xwing_pubkey: Some(vec![9; 32]),
        };
        let record_b = AccountRecord {
            kid: [7; 32],
            pubkey: [10; 32],
            name: "mallory".to_owned(),
            created_at: 2,
            xwing_pubkey: Some(vec![9; 32]),
        };
        store.put_account(&record_a).await.expect("insert account");
        store
            .put_account(&record_b)
            .await
            .expect("conflicting insert");
        let stored = store
            .get_account_by_kid(&[7; 32])
            .await
            .expect("stored account");
        assert_eq!(stored.pubkey, record_a.pubkey);
        assert_eq!(stored.name, "alice");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
