use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
    response::Response,
};
use backend::{
    AppState, RuntimeConfig, db::DataStore, rate_limit::RateLimiter, routes::api_router,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use mitsuzo_migration::Migrator;
use mitsuzo_types::{
    AccountProfileResponse, AccountRegistrationChallenge, AccountRegistrationProof,
    AccountXWingKeyRequest, AccountXWingKeyResponse, CHUNK_SIZE, ChallengeResponse, DataType,
    GetSaltResponse, UPLOAD_CHUNK_SIZE, split_paste_frame_with_nonce,
};
use mitsuzo_utils::{
    ContentCipherKind, decapsulate_xwing_account, derive_xwing_account_public_key, kid_from_pubkey,
    kid_from_xwing_pubkey, open_challenge, pubkey_from_scalar,
};
use sea_orm::{ConnectionTrait, Database, DatabaseConnection, DbBackend, Statement};
use sea_orm_migration::MigratorTrait;
use std::path::{Path, PathBuf};
use tower::ServiceExt;

const NONCE: [u8; 12] = [1; 12];
const KEY: [u8; 32] = [2; 32];
const PASSWORD_HASH: [u8; 32] = [3; 32];
const UPLOAD_TOKEN: [u8; 32] = [4; 32];

async fn fixture() -> (PathBuf, DatabaseConnection) {
    let dir = std::env::temp_dir().join(format!("mitsuzo-legacy-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(dir.join("files")).expect("create legacy files directory");
    let db = Database::connect(format!(
        "sqlite://{}/mitsuzo.sqlite?mode=rwc",
        dir.display()
    ))
    .await
    .expect("legacy fixture");
    Migrator::up(&db, Some(5))
        .await
        .expect("apply pre-UUID schema");
    (dir, db)
}

fn encrypt(length: usize) -> Vec<u8> {
    let plaintext = vec![6; length];
    let mut ciphertext = Vec::new();
    for (index, chunk) in plaintext.chunks(CHUNK_SIZE).enumerate() {
        ContentCipherKind::ChaCha20Poly1305
            .encrypt_chunk(&KEY, &NONCE, index as u32, chunk, &mut ciphertext)
            .expect("encrypt fixture chunk");
    }
    ciphertext
}

async fn insert_legacy_paste(
    db: &DatabaseConnection,
    dir: &Path,
    id: &str,
    encrypted_chunks: u32,
    stored: &[u8],
) {
    db.execute_raw(Statement::from_sql_and_values(
        DbBackend::Sqlite,
        "INSERT INTO pastes (id, try_count, expiration_timestamp, data_type, total_chunks, \
         received_chunks, allow_download, burn_after_read, burn_receipt_hash, burned, upload_token_hash)          VALUES (?, 5, 0, ?, ?, 1, 1, 0, zeroblob(32), 0, ?)",
        [id.into(), bitcode::encode(&DataType::File).into(), encrypted_chunks.into(),
            mitsuzo_utils::sha256_digest(&UPLOAD_TOKEN).to_vec().into()],
    )).await.expect("legacy fixture");
    db.execute_raw(Statement::from_sql_and_values(
        DbBackend::Sqlite,
        "INSERT INTO paste_credentials (paste_id, salt, password_hash) VALUES (?, ?, ?)",
        [
            id.into(),
            vec![5u8; 16].into(),
            PASSWORD_HASH.to_vec().into(),
        ],
    ))
    .await
    .expect("legacy fixture");
    db.execute_raw(Statement::from_sql_and_values(
        DbBackend::Sqlite,
        "INSERT INTO paste_chunks (paste_id, chunk_index) VALUES (?, 0)",
        [id.into()],
    ))
    .await
    .expect("legacy fixture");
    std::fs::write(dir.join("files").join(id), stored).expect("write fixture ciphertext");
    std::fs::write(dir.join("files").join(format!("{id}.nonce")), NONCE)
        .expect("write fixture nonce");
}

fn router(db: &DataStore) -> Router {
    api_router(AppState::new(
        db.clone(),
        RateLimiter::new(),
        RuntimeConfig {
            demo_mode: false,
            max_file_size: 100_000_000,
            max_ttl_seconds: 3600,
            trust_proxy: false,
            allowed_origins: Vec::new(),
        },
    ))
}

async fn request(
    router: &Router,
    method: &str,
    path: &str,
    credential: Option<(&str, &[u8])>,
    bytes: Vec<u8>,
) -> Response {
    let mut request = Request::builder().method(method).uri(path);
    if let Some((header, value)) = credential {
        request = request.header(header, STANDARD.encode(value));
    }
    router
        .clone()
        .oneshot(
            request
                .body(Body::from(bytes))
                .expect("build fixture request"),
        )
        .await
        .expect("legacy fixture")
}

async fn verify_download(api: &Router, id: &str, expected: &[u8]) {
    let salt = request(api, "GET", &format!("/paste/{id}/salt"), None, vec![]).await;
    assert_eq!(salt.status(), StatusCode::OK);
    let response: GetSaltResponse = bitcode::decode(
        &to_bytes(salt.into_body(), 1024)
            .await
            .expect("legacy fixture"),
    )
    .expect("legacy fixture");
    assert_eq!(response.salt.expect("password salt"), [5; 16]);
    let response = request(
        api,
        "GET",
        &format!("/paste/{id}/data"),
        Some(("X-Password-Hash", &PASSWORD_HASH)),
        vec![],
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), expected.len() + 1024)
        .await
        .expect("legacy fixture");
    let (meta, _, _, ciphertext, _) =
        split_paste_frame_with_nonce(&bytes).expect("decode downloaded paste");
    assert_eq!(meta.id, id);
    assert_eq!(meta.nonce, NONCE);
    assert_eq!(ciphertext, expected);
}

#[tokio::test]
async fn upgrade_preserves_complete_pastes_and_resumes_partial_uploads() {
    let (dir, db) = fixture().await;
    let complete = encrypt(CHUNK_SIZE + 1);
    insert_legacy_paste(&db, &dir, "123456", 2, &complete).await;
    let remaining_ciphertext = encrypt(UPLOAD_CHUNK_SIZE + 100 - 256 * 16);
    assert_eq!(remaining_ciphertext.len(), UPLOAD_CHUNK_SIZE + 100);
    insert_legacy_paste(
        &db,
        &dir,
        "123457",
        256,
        &remaining_ciphertext[..UPLOAD_CHUNK_SIZE],
    )
    .await;

    let complete_at_boundary = encrypt(UPLOAD_CHUNK_SIZE - 256 * 16);
    assert_eq!(complete_at_boundary.len(), UPLOAD_CHUNK_SIZE);
    insert_legacy_paste(&db, &dir, "123458", 256, &complete_at_boundary).await;
    insert_legacy_paste(
        &db,
        &dir,
        "123459",
        257,
        &remaining_ciphertext[..UPLOAD_CHUNK_SIZE],
    )
    .await;

    let store = DataStore::open(&dir).await.unwrap();
    let api = router(&store);
    verify_download(&api, "123456", &complete).await;
    assert_eq!(
        request(&api, "GET", "/paste/123459/salt", None, vec![])
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    // The snapshots at this full transport-chunk boundary look identical to
    // the server. Keep both readable and allow a token holder to resume.
    verify_download(&api, "123457", &remaining_ciphertext[..UPLOAD_CHUNK_SIZE]).await;
    verify_download(&api, "123458", &complete_at_boundary).await;
    assert_eq!(
        request(
            &api,
            "POST",
            "/paste/123458/complete",
            Some(("X-Upload-Token", &UPLOAD_TOKEN)),
            vec![],
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        request(
            &api,
            "PUT",
            "/paste/123458/chunk/1",
            Some(("X-Upload-Token", &UPLOAD_TOKEN)),
            vec![0; 100],
        )
        .await
        .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        request(
            &api,
            "PUT",
            "/paste/123457/chunk/1",
            Some(("X-Upload-Token", &UPLOAD_TOKEN)),
            remaining_ciphertext[UPLOAD_CHUNK_SIZE..].to_vec(),
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        request(
            &api,
            "POST",
            "/paste/123457/complete",
            Some(("X-Upload-Token", &UPLOAD_TOKEN)),
            vec![],
        )
        .await
        .status(),
        StatusCode::OK
    );
    verify_download(&api, "123457", &remaining_ciphertext).await;
    let before = store.resolve_paste("123456").await.unwrap().uid;
    assert_eq!(uuid::Uuid::parse_str(&before).unwrap().get_version_num(), 7);
    drop(api);
    drop(store);
    let reopened = DataStore::open(&dir).await.unwrap();
    assert_eq!(reopened.resolve_paste("123456").await.unwrap().uid, before);
    verify_download(&router(&reopened), "123456", &complete).await;
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn startup_resumes_after_partial_file_move_and_repairs_applied_v6() {
    let (dir, db) = fixture().await;
    let complete = encrypt(CHUNK_SIZE + 1);
    insert_legacy_paste(&db, &dir, "123456", 2, &complete).await;
    Migrator::up(&db, Some(1)).await.unwrap();
    let row = db
        .query_one_raw(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT uid FROM pastes WHERE id = '123456'",
        ))
        .await
        .unwrap()
        .unwrap();
    let uid = row.try_get::<String>("", "uid").unwrap();
    // Simulate process loss after moving the content, before moving its nonce.
    std::fs::rename(dir.join("files/123456"), dir.join("files").join(&uid)).unwrap();
    let previous_nonce = dir.join("files/123456.nonce");
    let new_nonce = dir.join("files").join(format!("{uid}.nonce"));
    // A conflicting file must abort startup without overwriting either side.
    std::fs::write(&new_nonce, [9; 12]).unwrap();
    assert!(DataStore::open(&dir).await.is_err());
    assert_eq!(std::fs::read(&previous_nonce).unwrap(), NONCE);
    assert_eq!(std::fs::read(&new_nonce).unwrap(), [9; 12]);
    std::fs::remove_file(&new_nonce).unwrap();

    let store = DataStore::open(&dir).await.unwrap();
    assert_eq!(store.resolve_paste("123456").await.unwrap().uid, uid);
    assert!(!previous_nonce.exists());
    assert_eq!(std::fs::read(&new_nonce).unwrap(), NONCE);
    verify_download(&router(&store), "123456", &complete).await;
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn upgraded_xwing_accounts_require_fresh_proof_and_legacy_ids_remain_usable() {
    let (dir, db) = fixture().await;
    let scalar = [8; 32];
    let public = pubkey_from_scalar(&scalar);
    let xwing = derive_xwing_account_public_key(&scalar).unwrap();
    let legacy_kid = kid_from_pubkey(&public);
    let xwing_kid = kid_from_xwing_pubkey(&xwing);
    for kid in [legacy_kid, xwing_kid] {
        db.execute_raw(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "INSERT INTO accounts (kid, pubkey, name, created_at, xwing_pubkey) VALUES (?, ?, ?, 1, ?)",
            [kid.to_vec().into(), public.to_vec().into(), "owner".into(), xwing.clone().into()],
        )).await.unwrap();
    }
    let store = DataStore::open(&dir).await.unwrap();
    assert!(store.get_account_by_kid(&legacy_kid).await.is_some());
    assert!(store.get_account_by_kid(&xwing_kid).await.is_none());
    let (record, revision) = store
        .get_account_by_kid_unverified(&xwing_kid)
        .await
        .unwrap();
    assert_eq!(record.name, "owner");
    assert_eq!(record.pubkey, public);
    assert_eq!(record.xwing_pubkey.unwrap(), xwing);
    assert_eq!(revision, 0);

    let api = router(&store);
    let kid_hex: String = xwing_kid.iter().map(|byte| format!("{byte:02x}")).collect();
    let profile_url = format!("/account/{kid_hex}");
    let registration_url = format!("{profile_url}/registration");
    let login_url = format!("{profile_url}/challenge");
    assert_eq!(
        request(&api, "GET", &login_url, None, vec![])
            .await
            .status(),
        StatusCode::NOT_FOUND
    );

    let challenge = request(&api, "GET", &registration_url, None, vec![]).await;
    assert_eq!(challenge.status(), StatusCode::OK);
    let challenge: AccountRegistrationChallenge =
        bitcode::decode(&to_bytes(challenge.into_body(), 4096).await.unwrap()).unwrap();
    let solve = |challenge: &ChallengeResponse| {
        open_challenge(
            &scalar,
            &challenge.ephemeral_pub,
            &challenge.nonce,
            &challenge.sealed,
        )
        .unwrap()
    };
    let proof = AccountRegistrationProof {
        public_key: xwing.clone(),
        challenge_response: solve(&challenge.challenge),
        xwing_response: decapsulate_xwing_account(&scalar, &challenge.xwing_ciphertext).unwrap(),
    };
    let verified = request(
        &api,
        "POST",
        &registration_url,
        None,
        bitcode::encode(&proof),
    )
    .await;
    assert_eq!(verified.status(), StatusCode::OK);

    // The v0.15.10 CLI reads the profile and confirms the existing key with its login challenge.
    let profile = request(&api, "GET", &profile_url, None, vec![]).await;
    assert_eq!(profile.status(), StatusCode::OK);
    let profile: AccountProfileResponse =
        bitcode::decode(&to_bytes(profile.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(profile.kid, xwing_kid);
    assert_eq!(profile.name, "owner");
    let login = request(&api, "GET", &login_url, None, vec![]).await;
    assert_eq!(login.status(), StatusCode::OK);
    let login: ChallengeResponse =
        bitcode::decode(&to_bytes(login.into_body(), 4096).await.unwrap()).unwrap();
    let response = request(
        &api,
        "POST",
        &format!("{profile_url}/xwing"),
        None,
        bitcode::encode(&AccountXWingKeyRequest {
            public_key: xwing.clone(),
            challenge_response: solve(&login),
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let confirmation: AccountXWingKeyResponse =
        bitcode::decode(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(confirmation.public_key, xwing);
    std::fs::remove_dir_all(dir).unwrap();
}
