//! Dynamic HTTP and concurrency regressions for reported security findings.
//! These exercise the real Router, persistence layer, filesystem, and
//! concurrency behavior rather than asserting on source text.
use axum::body::{Body, Bytes};
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use backend::db::DataStore;
use backend::rate_limit::RateLimiter;
use backend::routes::api_router;
use backend::{AppState, RuntimeConfig};
use base64::Engine as _;
use bitcode::encode;
use futures::{StreamExt, stream};
use mitsuzo_types::{
    AccountProfileResponse, AccountRecord, AccountRegistrationChallenge, AccountRegistrationProof,
    AccountXWingKeyRequest, AccountXWingKeyResponse, ChallengeResponse, ChangeNameRequest,
    ChangePasswordRequest, CreatePasteHeader, DataType, FailedAttempt, InitPasteResponse,
    KeyEnvelope, RegisterAccountRequest, split_paste_frame_with_nonce,
};
use mitsuzo_utils::{
    decapsulate_xwing_account, derive_xwing_account_public_key, generate_x25519_keypair,
    kid_from_xwing_pubkey, open_challenge, pubkey_from_scalar,
};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tower::ServiceExt;

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

async fn test_state(max_file_size: u64) -> (AppState, PathBuf, DataStore) {
    let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("mitsuzo-security-test-{}-{id}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let db = DataStore::open(&dir).await.expect("open store");
    let config = RuntimeConfig {
        demo_mode: false,
        max_ttl_seconds: 43200,
        max_file_size,
        trust_proxy: false,
        allowed_origins: vec![],
    };
    let state = AppState::new(db.clone(), RateLimiter::new(), config);
    (state, dir, db)
}

fn password_header() -> CreatePasteHeader {
    CreatePasteHeader {
        nonce: [1u8; 12],
        salt: Some([9u8; 16]),
        password_hash: Some([7u8; 32]),
        key: Some(KeyEnvelope {
            wrap_nonce: [2u8; 12],
            wrapped_key: [3u8; 48],
        }),
        try_count: Some(5),
        ttl_seconds: Some(3600),
        data_type: DataType::Text,
        filename: None,
        content_type: None,
        total_chunks: 1,
        allow_download: true,
        burn_after_read: false,
        burn_receipt_hash: [4u8; 32],
        recipient: None,
        recipient_pub: None,
    }
}

fn request(
    method: Method,
    uri: &str,
    peer: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let mut req = builder.body(Body::from(body)).expect("build request");
    req.extensions_mut().insert(ConnectInfo(
        format!("{peer}:12345")
            .parse::<SocketAddr>()
            .expect("peer addr"),
    ));
    req
}

async fn body_bytes(response: axum::response::Response) -> Vec<u8> {
    axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("read body")
        .to_vec()
}

async fn create_paste(
    router: &axum::Router,
    peer: &str,
    header: &CreatePasteHeader,
) -> InitPasteResponse {
    let response = router
        .clone()
        .oneshot(request(Method::POST, "/paste", peer, &[], encode(header)))
        .await
        .expect("init request");
    assert_eq!(response.status(), StatusCode::OK);
    bitcode::decode(&body_bytes(response).await).expect("init response")
}

async fn upload_chunk(
    router: &axum::Router,
    peer: &str,
    id: &str,
    index: u32,
    token: &str,
    body: Vec<u8>,
) -> StatusCode {
    router
        .clone()
        .oneshot(request(
            Method::PUT,
            &format!("/paste/{id}/chunk/{index}"),
            peer,
            &[("x-upload-token", token)],
            body,
        ))
        .await
        .expect("upload request")
        .status()
}

async fn complete_paste(router: &axum::Router, peer: &str, id: &str, token: &str) -> StatusCode {
    router
        .clone()
        .oneshot(request(
            Method::POST,
            &format!("/paste/{id}/complete"),
            peer,
            &[("x-upload-token", token)],
            vec![],
        ))
        .await
        .expect("complete request")
        .status()
}

async fn create_completed_paste(
    router: &axum::Router,
    peer: &str,
    header: &CreatePasteHeader,
) -> InitPasteResponse {
    let init = create_paste(router, peer, header).await;
    let token = b64(&init.upload_token);
    assert_eq!(
        upload_chunk(router, peer, &init.id, 0, &token, vec![0u8; 32]).await,
        StatusCode::OK
    );
    assert_eq!(
        complete_paste(router, peer, &init.id, &token).await,
        StatusCode::OK
    );
    init
}

struct PermissionGuard {
    path: PathBuf,
    original: std::fs::Permissions,
}

impl PermissionGuard {
    fn readonly(path: &Path) -> Self {
        let original = std::fs::metadata(path).expect("metadata").permissions();
        let mut locked = original.clone();
        locked.set_mode(0o555);
        std::fs::set_permissions(path, locked).expect("chmod readonly");
        Self {
            path: path.to_path_buf(),
            original,
        }
    }
}

impl Drop for PermissionGuard {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(&self.path, self.original.clone());
    }
}

fn solve_account_challenge(secret: &[u8; 32], challenge: &ChallengeResponse) -> [u8; 32] {
    open_challenge(
        secret,
        &challenge.ephemeral_pub,
        &challenge.nonce,
        &challenge.sealed,
    )
    .expect("solve x25519 challenge")
}

fn solve_registration_challenge(
    secret: &[u8; 32],
    registration: &AccountRegistrationChallenge,
) -> ([u8; 32], [u8; 32]) {
    (
        solve_account_challenge(secret, &registration.challenge),
        decapsulate_xwing_account(secret, &registration.xwing_ciphertext)
            .expect("solve xwing challenge"),
    )
}

async fn register_verified_account(
    router: &axum::Router,
    peer: &str,
    secret: &[u8; 32],
) -> ([u8; 32], Vec<u8>, Vec<u8>) {
    let pubkey = pubkey_from_scalar(secret);
    let xwing_pubkey = derive_xwing_account_public_key(secret).expect("xwing public key");
    let kid = kid_from_xwing_pubkey(&xwing_pubkey);
    let kid_hex: String = kid.iter().map(|byte| format!("{byte:02x}")).collect();
    let registration = RegisterAccountRequest {
        kid,
        pubkey,
        xwing_pubkey: xwing_pubkey.clone(),
        name: "owner".to_string(),
    };
    let response = router
        .clone()
        .oneshot(request(
            Method::POST,
            "/account",
            peer,
            &[],
            encode(&registration),
        ))
        .await
        .expect("register");
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let response = router
        .clone()
        .oneshot(request(
            Method::GET,
            &format!("/account/{kid_hex}/registration"),
            peer,
            &[],
            vec![],
        ))
        .await
        .expect("challenge");
    assert_eq!(response.status(), StatusCode::OK);
    let challenge: AccountRegistrationChallenge =
        bitcode::decode(&body_bytes(response).await).expect("challenge decode");
    let (challenge_response, xwing_response) = solve_registration_challenge(secret, &challenge);
    let response = router
        .clone()
        .oneshot(request(
            Method::POST,
            &format!("/account/{kid_hex}/registration"),
            peer,
            &[],
            encode(&AccountRegistrationProof {
                public_key: xwing_pubkey.clone(),
                challenge_response,
                xwing_response,
            }),
        ))
        .await
        .expect("verify account");
    assert_eq!(response.status(), StatusCode::OK);
    (kid, xwing_pubkey, pubkey.to_vec())
}

#[tokio::test]
async fn burn_rejects_non_burn_paste_and_wrong_receipts() {
    let (state, dir, db) = test_state(64 * 1024 * 1024).await;
    let router = api_router(state);
    let peer = "203.0.113.101";
    let mut header = password_header();
    header.burn_receipt_hash = [0u8; 32];
    let init = create_completed_paste(&router, peer, &header).await;

    let response = router
        .clone()
        .oneshot(request(
            Method::POST,
            &format!("/paste/{}/burn", init.id),
            peer,
            &[],
            vec![0u8; 32],
        ))
        .await
        .expect("burn non-burn paste");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(db.resolve_paste(&init.id).await.is_some());

    header.burn_after_read = true;
    header.burn_receipt_hash = [9u8; 32];
    let init = create_completed_paste(&router, peer, &header).await;
    let wrong = router
        .clone()
        .oneshot(request(
            Method::POST,
            &format!("/paste/{}/burn", init.id),
            peer,
            &[],
            vec![1u8; 32],
        ))
        .await
        .expect("burn wrong receipt");
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
    assert!(db.resolve_paste(&init.id).await.is_some());
    let correct = router
        .oneshot(request(
            Method::POST,
            &format!("/paste/{}/burn", init.id),
            peer,
            &[],
            vec![9u8; 32],
        ))
        .await
        .expect("burn correct receipt");
    assert_eq!(correct.status(), StatusCode::OK);
    assert!(db.resolve_paste(&init.id).await.is_none());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn v01510_cli_can_repeat_password_downloads() {
    let (state, dir, db) = test_state(64 * 1024 * 1024).await;
    let router = api_router(state);
    let peer = "203.0.113.102";
    let init = create_completed_paste(&router, peer, &password_header()).await;
    let path = format!("/paste/{}/data", init.id);
    let correct = b64(&[7; 32]);
    let read = |range: &str| {
        router.clone().oneshot(request(
            Method::GET,
            &path,
            peer,
            &[("x-password-hash", &correct), ("range", range)],
            vec![],
        ))
    };

    // The released CLI sends the password hash for its probe and eight parallel ranges.
    for download in 1..=4 {
        let probe = read("bytes=0-0").await.unwrap();
        assert_eq!(
            probe.status(),
            StatusCode::PARTIAL_CONTENT,
            "download {download} probe"
        );
        let ranges = (0..8).map(|part| read(&format!("bytes={}-{}", part * 4, part * 4 + 3)));
        for response in futures::future::join_all(ranges).await {
            let response = response.unwrap();
            assert_eq!(
                response.status(),
                StatusCode::PARTIAL_CONTENT,
                "download {download} range"
            );
            let body = body_bytes(response).await;
            let (_, _, _, slice, _) = split_paste_frame_with_nonce(&body).unwrap();
            assert_eq!(slice, &[0; 4]);
        }
    }
    assert_eq!(db.resolve_paste(&init.id).await.unwrap().try_count, 5);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn authenticated_ranges_keep_working_after_the_password_guess_budget_is_exhausted() {
    let (state, dir, db) = test_state(64 * 1024 * 1024).await;
    let router = api_router(state);
    let peer = "203.0.113.102";
    let mut header = password_header();
    header.try_count = Some(100);
    let init = create_completed_paste(&router, peer, &header).await;
    let other = create_completed_paste(&router, peer, &header).await;
    let path = format!("/paste/{}/data", init.id);
    let correct = b64(&[7; 32]);
    let wrong = b64(&[0; 32]);
    let token_header = mitsuzo_types::DOWNLOAD_TOKEN_HEADER;
    let password_read = |answer: &str| {
        router.clone().oneshot(request(
            Method::GET,
            &path,
            peer,
            &[("x-password-hash", answer), ("range", "bytes=0-0")],
            vec![],
        ))
    };
    let probe = password_read(&correct).await.unwrap();
    assert_eq!(probe.status(), StatusCode::PARTIAL_CONTENT);
    let token = probe
        .headers()
        .get(token_header)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    let guesses = futures::future::join_all((0..11).map(|_| password_read(&wrong))).await;
    let statuses: Vec<_> = guesses
        .into_iter()
        .map(|response| response.unwrap().status())
        .collect();
    assert_eq!(
        statuses
            .iter()
            .filter(|&&status| status == StatusCode::UNAUTHORIZED)
            .count(),
        10
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|&&status| status == StatusCode::TOO_MANY_REQUESTS)
            .count(),
        1
    );
    assert_eq!(
        password_read(&wrong).await.unwrap().status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        password_read(&correct).await.unwrap().status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    let reads = (0..20).map(|_| {
        router.clone().oneshot(request(
            Method::GET,
            &path,
            peer,
            &[(token_header, &token), ("range", "bytes=0-0")],
            vec![],
        ))
    });
    for response in futures::future::join_all(reads).await {
        assert_eq!(response.unwrap().status(), StatusCode::PARTIAL_CONTENT);
    }
    assert_eq!(db.resolve_paste(&init.id).await.unwrap().try_count, 90);

    let wrong_paste = router
        .clone()
        .oneshot(request(
            Method::GET,
            &format!("/paste/{}/data", other.id),
            peer,
            &[(token_header, &token), ("range", "bytes=0-0")],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(wrong_paste.status(), StatusCode::UNAUTHORIZED);
    let no_range = router
        .clone()
        .oneshot(request(
            Method::GET,
            &path,
            peer,
            &[(token_header, &token)],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(no_range.status(), StatusCode::BAD_REQUEST);

    let update = ChangePasswordRequest {
        salt: [15; 16],
        password_hash: [16; 32],
        key: header.key.unwrap(),
    };
    let changed = router
        .clone()
        .oneshot(request(
            Method::POST,
            &format!("/paste/{}/password", init.id),
            "203.0.113.125",
            &[("x-password-hash", &correct)],
            encode(&update),
        ))
        .await
        .unwrap();
    assert_eq!(changed.status(), StatusCode::OK);
    let old_token = router
        .oneshot(request(
            Method::GET,
            &path,
            peer,
            &[(token_header, &token), ("range", "bytes=0-0")],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(old_token.status(), StatusCode::UNAUTHORIZED);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_wrong_guesses_cannot_exceed_try_count() {
    let (state, dir, _db) = test_state(64 * 1024 * 1024).await;
    let router = api_router(state);
    let mut header = password_header();
    header.try_count = Some(1);
    let init = create_completed_paste(&router, "203.0.113.103", &header).await;

    let attempts = 32usize;
    let barrier = Arc::new(tokio::sync::Barrier::new(attempts));
    let mut tasks = Vec::new();
    for index in 0..attempts {
        let router = router.clone();
        let id = init.id.clone();
        let barrier = barrier.clone();
        tasks.push(tokio::spawn(async move {
            let peer = format!("198.51.100.{}", index + 1);
            let wrong = b64(&[((index as u8).wrapping_add(100)); 32]);
            let req = request(
                Method::GET,
                &format!("/paste/{id}"),
                &peer,
                &[("x-password-hash", wrong.as_str())],
                vec![],
            );
            barrier.wait().await;
            router.oneshot(req).await.expect("guess request").status()
        }));
    }
    let mut statuses = Vec::new();
    for task in tasks {
        statuses.push(task.await.expect("guess task"));
    }
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == StatusCode::UNAUTHORIZED)
            .count(),
        1,
        "statuses: {statuses:?}"
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == StatusCode::NOT_FOUND)
            .count(),
        attempts - 1,
        "statuses: {statuses:?}"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn missing_password_header_does_not_consume_try_count() {
    let (state, dir, db) = test_state(64 * 1024 * 1024).await;
    let router = api_router(state);
    let peer = "203.0.113.104";
    let init = create_completed_paste(&router, peer, &password_header()).await;

    for _ in 0..5 {
        let response = router
            .clone()
            .oneshot(request(
                Method::GET,
                &format!("/paste/{}", init.id),
                peer,
                &[],
                vec![],
            ))
            .await
            .expect("headerless request");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let failed: FailedAttempt =
            bitcode::decode(&body_bytes(response).await).expect("failed body");
        assert_eq!(failed.try_count, 5);
    }
    let model = db.resolve_paste(&init.id).await.expect("paste not deleted");
    assert_eq!(model.try_count, 5);

    let correct = b64(&[7u8; 32]);
    let response = router
        .oneshot(request(
            Method::GET,
            &format!("/paste/{}", init.id),
            peer,
            &[("x-password-hash", correct.as_str())],
            vec![],
        ))
        .await
        .expect("correct fetch");
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_bytes(response).await;
    let (meta, _, _, _, _) = split_paste_frame_with_nonce(&body).expect("frame");
    assert_eq!(meta.try_count, 5);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn pending_account_challenges_are_not_replaced() {
    let (state, dir, _db) = test_state(64 * 1024 * 1024).await;
    let router = api_router(state);
    let owner_peer = "203.0.113.105";
    let attacker_peer = "203.0.113.106";
    let (secret, _) = generate_x25519_keypair().expect("keypair");
    let (kid, _xwing, _pubkey) = register_verified_account(&router, owner_peer, &secret).await;
    let kid_hex: String = kid.iter().map(|byte| format!("{byte:02x}")).collect();

    let response = router
        .clone()
        .oneshot(request(
            Method::GET,
            &format!("/account/{kid_hex}/challenge"),
            owner_peer,
            &[],
            vec![],
        ))
        .await
        .expect("owner challenge");
    assert_eq!(response.status(), StatusCode::OK);
    let owner_challenge: ChallengeResponse =
        bitcode::decode(&body_bytes(response).await).expect("challenge");
    let owner_answer = solve_account_challenge(&secret, &owner_challenge);

    let response = router
        .clone()
        .oneshot(request(
            Method::GET,
            &format!("/account/{kid_hex}/challenge"),
            attacker_peer,
            &[],
            vec![],
        ))
        .await
        .expect("attacker challenge");
    assert_eq!(response.status(), StatusCode::OK);
    let attacker_challenge: ChallengeResponse =
        bitcode::decode(&body_bytes(response).await).expect("challenge");
    let replacement_answer = solve_account_challenge(&secret, &attacker_challenge);

    let response = router
        .clone()
        .oneshot(request(
            Method::POST,
            &format!("/account/{kid_hex}/name"),
            owner_peer,
            &[],
            encode(&ChangeNameRequest {
                name: "owner-renamed".to_string(),
                challenge_response: owner_answer,
            }),
        ))
        .await
        .expect("first name change");
    assert_eq!(response.status(), StatusCode::OK);
    let response = router
        .oneshot(request(
            Method::POST,
            &format!("/account/{kid_hex}/name"),
            owner_peer,
            &[],
            encode(&ChangeNameRequest {
                name: "owner-renamed-again".to_string(),
                challenge_response: replacement_answer,
            }),
        ))
        .await
        .expect("second name change");
    assert_eq!(response.status(), StatusCode::OK);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn chunk_probing_endpoint_is_rate_limited() {
    let (state, dir, _db) = test_state(64 * 1024 * 1024).await;
    let router = api_router(state);
    let peer = "203.0.113.107";
    let init = create_paste(&router, peer, &password_header()).await;
    let mut ok = 0usize;
    let mut missing = 0usize;
    let mut limited = 0usize;
    for index in 0..100 {
        let id = if index % 2 == 0 {
            init.id.clone()
        } else {
            "000000".to_string()
        };
        let response = router
            .clone()
            .oneshot(request(
                Method::GET,
                &format!("/paste/{id}/chunks"),
                peer,
                &[],
                vec![],
            ))
            .await
            .expect("chunk probe");
        match response.status() {
            StatusCode::OK => ok += 1,
            StatusCode::NOT_FOUND => missing += 1,
            StatusCode::TOO_MANY_REQUESTS => limited += 1,
            other => panic!("unexpected status: {other}"),
        }
    }
    assert_eq!(ok, 30);
    assert_eq!(missing, 30);
    assert_eq!(limited, 40);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn upload_enforces_declared_size_and_checks_token_before_reading_body() {
    let (state, dir, db) = test_state(64 * 1024 * 1024).await;
    let router = api_router(state);
    let peer = "203.0.113.108";
    let init = create_paste(&router, peer, &password_header()).await;
    let token = b64(&init.upload_token);
    let uid = db.resolve_paste(&init.id).await.expect("paste").uid;

    let response = router
        .clone()
        .oneshot(request(
            Method::PUT,
            &format!("/paste/{}/chunk/0", init.id),
            peer,
            &[("x-upload-token", token.as_str())],
            vec![0u8; 4 * 1024 * 1024],
        ))
        .await
        .expect("oversized chunk");
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let response = router
        .clone()
        .oneshot(request(
            Method::PUT,
            &format!("/paste/{}/chunk/1", init.id),
            peer,
            &[("x-upload-token", token.as_str())],
            vec![0u8; 32],
        ))
        .await
        .expect("extra chunk");
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(db.get_content_path(&uid).await.is_none());

    let second = create_paste(&router, peer, &password_header()).await;
    let body_stream =
        stream::once(async { Ok::<Bytes, std::io::Error>(Bytes::from(vec![0u8; 1024])) })
            .chain(stream::pending::<Result<Bytes, std::io::Error>>());
    let mut req = Request::builder()
        .method(Method::PUT)
        .uri(format!("/paste/{}/chunk/0", second.id))
        .header("content-length", "16777216")
        .body(Body::from_stream(body_stream))
        .expect("streaming request");
    req.extensions_mut().insert(ConnectInfo(
        format!("{peer}:12345").parse::<SocketAddr>().expect("peer"),
    ));
    let outcome = tokio::time::timeout(Duration::from_millis(300), router.oneshot(req)).await;
    let response = outcome
        .expect("token must be checked before reading body")
        .expect("infallible response");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn short_chunks_are_rejected_and_incomplete_uploads_are_not_served() {
    let (state, dir, _db) = test_state(64 * 1024 * 1024).await;
    let router = api_router(state);
    let peer = "203.0.113.109";
    let mut header = password_header();
    header.total_chunks = 257;
    let init = create_paste(&router, peer, &header).await;
    let token = b64(&init.upload_token);

    assert_eq!(
        upload_chunk(&router, peer, &init.id, 0, &token, vec![0u8; 1]).await,
        StatusCode::OK
    );
    let response = upload_chunk(&router, peer, &init.id, 1, &token, vec![0u8; 8192]).await;
    assert_eq!(response, StatusCode::CONFLICT);
    assert_eq!(
        complete_paste(&router, peer, &init.id, &token).await,
        StatusCode::CONFLICT
    );
    let correct = b64(&[7u8; 32]);
    let response = router
        .oneshot(request(
            Method::GET,
            &format!("/paste/{}/data", init.id),
            peer,
            &[("x-password-hash", correct.as_str())],
            vec![],
        ))
        .await
        .expect("download incomplete");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn out_of_order_final_short_chunk_is_accepted_with_full_earlier_chunks() {
    let (state, dir, _db) = test_state(64 * 1024 * 1024).await;
    let router = api_router(state);
    let peer = "203.0.113.116";
    let mut header = password_header();
    header.total_chunks = 257;
    let init = create_paste(&router, peer, &header).await;
    let token = b64(&init.upload_token);
    // Upload the short final network chunk first, then the full earlier chunk.
    assert_eq!(
        upload_chunk(&router, peer, &init.id, 1, &token, vec![0u8; 5_000]).await,
        StatusCode::OK
    );
    assert_eq!(
        upload_chunk(
            &router,
            peer,
            &init.id,
            0,
            &token,
            vec![0u8; mitsuzo_types::UPLOAD_CHUNK_SIZE],
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        complete_paste(&router, peer, &init.id, &token).await,
        StatusCode::OK
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn completed_paste_is_immutable_and_only_finalized_content_is_downloadable() {
    let (state, dir, _db) = test_state(64 * 1024 * 1024).await;
    let router = api_router(state);
    let peer = "203.0.113.110";
    let init = create_paste(&router, peer, &password_header()).await;
    let token = b64(&init.upload_token);
    let correct = b64(&[7u8; 32]);

    let response = router
        .clone()
        .oneshot(request(
            Method::GET,
            &format!("/paste/{}/data", init.id),
            peer,
            &[("x-password-hash", correct.as_str())],
            vec![],
        ))
        .await
        .expect("download before upload");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        upload_chunk(&router, peer, &init.id, 0, &token, vec![0u8; 32]).await,
        StatusCode::OK
    );
    let response = router
        .clone()
        .oneshot(request(
            Method::GET,
            &format!("/paste/{}/data", init.id),
            peer,
            &[("x-password-hash", correct.as_str())],
            vec![],
        ))
        .await
        .expect("download after upload");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        complete_paste(&router, peer, &init.id, &token).await,
        StatusCode::OK
    );
    let response = router
        .clone()
        .oneshot(request(
            Method::GET,
            &format!("/paste/{}/data", init.id),
            peer,
            &[("x-password-hash", correct.as_str())],
            vec![],
        ))
        .await
        .expect("download finalized");
    assert_eq!(response.status(), StatusCode::OK);

    assert_eq!(
        upload_chunk(&router, peer, &init.id, 0, &token, vec![1u8; 32]).await,
        StatusCode::CONFLICT
    );
    let cancel = router
        .oneshot(request(
            Method::POST,
            &format!("/paste/{}/cancel", init.id),
            peer,
            &[("x-upload-token", token.as_str())],
            vec![],
        ))
        .await
        .expect("cancel finalized");
    assert_eq!(cancel.status(), StatusCode::CONFLICT);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_password_changes_only_one_old_password_holder_wins() {
    let (state, dir, _db) = test_state(64 * 1024 * 1024).await;
    let router = api_router(state);
    let mut header = password_header();
    header.try_count = Some(100);
    let init = create_completed_paste(&router, "203.0.113.111", &header).await;
    let old_hash = b64(&[7u8; 32]);
    let attempts = 12usize;
    let barrier = Arc::new(tokio::sync::Barrier::new(attempts));
    let mut tasks = Vec::new();
    for index in 0..attempts {
        let router = router.clone();
        let id = init.id.clone();
        let barrier = barrier.clone();
        let old_hash = old_hash.clone();
        tasks.push(tokio::spawn(async move {
            let new_hash = [40u8 + index as u8; 32];
            let body = encode(&ChangePasswordRequest {
                salt: [60u8 + index as u8; 16],
                password_hash: new_hash,
                key: KeyEnvelope {
                    wrap_nonce: [1u8 + index as u8; 12],
                    wrapped_key: [2u8 + index as u8; 48],
                },
            });
            let peer = format!("198.51.102.{}", index + 1);
            let req = request(
                Method::POST,
                &format!("/paste/{id}/password"),
                &peer,
                &[("x-password-hash", old_hash.as_str())],
                body,
            );
            barrier.wait().await;
            let status = router.oneshot(req).await.expect("change request").status();
            (index, new_hash, status)
        }));
    }
    let mut winners = Vec::new();
    for task in tasks {
        let result = task.await.expect("change task");
        if result.2 == StatusCode::OK {
            winners.push(result);
        } else {
            assert!(
                result.2 == StatusCode::CONFLICT || result.2 == StatusCode::UNAUTHORIZED,
                "unexpected status: {}",
                result.2
            );
        }
    }
    assert_eq!(
        winners.len(),
        1,
        "expected exactly one password change winner"
    );
    let winner_hash = b64(&winners[0].1);
    let response = router
        .oneshot(request(
            Method::GET,
            &format!("/paste/{}/data", init.id),
            "203.0.113.111",
            &[("x-password-hash", winner_hash.as_str())],
            vec![],
        ))
        .await
        .expect("fetch with winning password");
    assert_eq!(response.status(), StatusCode::OK);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn failed_burn_is_a_retryable_tombstone_and_never_serves_content() {
    let (state, dir, db) = test_state(64 * 1024 * 1024).await;
    let router = api_router(state);
    let peer = "203.0.113.112";
    let mut header = password_header();
    header.burn_after_read = true;
    header.burn_receipt_hash = [9u8; 32];
    let init = create_completed_paste(&router, peer, &header).await;
    let uid = db.resolve_paste(&init.id).await.expect("paste").uid;
    let files_dir = dir.join("files");
    let content_path = files_dir.join(&uid);
    assert!(content_path.exists());
    let guard = PermissionGuard::readonly(&files_dir);

    let response = router
        .clone()
        .oneshot(request(
            Method::POST,
            &format!("/paste/{}/burn", init.id),
            peer,
            &[],
            vec![9u8; 32],
        ))
        .await
        .expect("burn request");
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(content_path.exists());

    let correct = b64(&[7u8; 32]);
    let response = router
        .clone()
        .oneshot(request(
            Method::GET,
            &format!("/paste/{}/data", init.id),
            peer,
            &[("x-password-hash", correct.as_str())],
            vec![],
        ))
        .await
        .expect("burned download attempt");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    drop(guard);

    let deleted = db.cleanup_expired().await;
    assert!(deleted >= 1);
    assert!(!content_path.exists());
    assert!(db.resolve_paste(&init.id).await.is_none());
    let response = router
        .oneshot(request(
            Method::GET,
            &format!("/paste/{}/salt", init.id),
            peer,
            &[],
            vec![],
        ))
        .await
        .expect("salt after cleanup");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_burn_only_one_request_succeeds() {
    let (state, dir, db) = test_state(64 * 1024 * 1024).await;
    let router = api_router(state);
    let mut header = password_header();
    header.burn_after_read = true;
    header.burn_receipt_hash = [9u8; 32];
    let init = create_completed_paste(&router, "203.0.113.113", &header).await;
    let uid = db.resolve_paste(&init.id).await.expect("paste").uid;
    let attempts = 12usize;
    let barrier = Arc::new(tokio::sync::Barrier::new(attempts));
    let mut tasks = Vec::new();
    for index in 0..attempts {
        let router = router.clone();
        let id = init.id.clone();
        let barrier = barrier.clone();
        tasks.push(tokio::spawn(async move {
            let peer = format!("198.51.103.{}", index + 1);
            let req = request(
                Method::POST,
                &format!("/paste/{id}/burn"),
                &peer,
                &[],
                vec![9u8; 32],
            );
            barrier.wait().await;
            router.oneshot(req).await.expect("burn").status()
        }));
    }
    let mut ok = 0usize;
    for task in tasks {
        let status = task.await.expect("burn task");
        match status {
            StatusCode::OK => ok += 1,
            StatusCode::NOT_FOUND | StatusCode::GONE => {}
            other => panic!("unexpected burn status: {other}"),
        }
    }
    assert_eq!(ok, 1);
    assert!(db.resolve_paste(&init.id).await.is_none());
    assert!(!dir.join("files").join(uid).exists());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn burn_blocks_new_downloads_while_admitted_streams_can_finish() {
    let (state, dir, _) = test_state(64 * 1024 * 1024).await;
    let router = api_router(state);
    let peer = "203.0.113.113";
    let mut header = password_header();
    header.burn_after_read = true;
    header.burn_receipt_hash = [9; 32];
    let init = create_completed_paste(&router, peer, &header).await;
    let path = format!("/paste/{}/data", init.id);
    let password = b64(&[7; 32]);
    let read = || {
        router.clone().oneshot(request(
            Method::GET,
            &path,
            peer,
            &[("x-password-hash", &password)],
            vec![],
        ))
    };
    let (first, second) = tokio::join!(read(), read());
    let first = first.unwrap();
    let second = second.unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    assert_eq!(second.status(), StatusCode::OK);
    let burned = router
        .clone()
        .oneshot(request(
            Method::POST,
            &format!("/paste/{}/burn", init.id),
            peer,
            &[],
            vec![9; 32],
        ))
        .await
        .unwrap();
    assert_eq!(burned.status(), StatusCode::OK);
    assert_eq!(read().await.unwrap().status(), StatusCode::NOT_FOUND);
    assert_eq!(body_bytes(first).await, body_bytes(second).await);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn account_registration_proves_both_keys_and_verified_keys_are_immutable() {
    let (state, dir, db) = test_state(64 * 1024 * 1024).await;
    let router = api_router(state);
    let owner_peer = "203.0.113.114";
    let attacker_peer = "203.0.113.115";
    let (victim_secret, _) = generate_x25519_keypair().expect("victim keypair");
    let (attacker_secret, attacker_pub) = generate_x25519_keypair().expect("attacker keypair");
    let victim_pub = pubkey_from_scalar(&victim_secret);
    let victim_xwing = derive_xwing_account_public_key(&victim_secret).expect("xwing");
    let kid = kid_from_xwing_pubkey(&victim_xwing);
    let kid_hex: String = kid.iter().map(|byte| format!("{byte:02x}")).collect();

    let attacker_registration = RegisterAccountRequest {
        kid,
        pubkey: attacker_pub,
        xwing_pubkey: victim_xwing.clone(),
        name: "attacker".to_string(),
    };
    let response = router
        .clone()
        .oneshot(request(
            Method::POST,
            "/account",
            attacker_peer,
            &[],
            encode(&attacker_registration),
        ))
        .await
        .expect("pending registration");
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let response = router
        .clone()
        .oneshot(request(
            Method::GET,
            &format!("/account/{kid_hex}"),
            attacker_peer,
            &[],
            vec![],
        ))
        .await
        .expect("pending profile");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let login = router
        .clone()
        .oneshot(request(
            Method::GET,
            &format!("/account/{kid_hex}/challenge"),
            owner_peer,
            &[],
            vec![],
        ))
        .await
        .expect("pending account login");
    assert_eq!(login.status(), StatusCode::NOT_FOUND);
    let legacy_confirmation = AccountXWingKeyRequest {
        public_key: victim_xwing.clone(),
        challenge_response: [0; 32],
    };
    let legacy = router
        .clone()
        .oneshot(request(
            Method::POST,
            &format!("/account/{kid_hex}/xwing"),
            owner_peer,
            &[],
            encode(&legacy_confirmation),
        ))
        .await
        .expect("pending legacy confirmation");
    assert_eq!(legacy.status(), StatusCode::NOT_FOUND);

    let response = router
        .clone()
        .oneshot(request(
            Method::GET,
            &format!("/account/{kid_hex}/registration"),
            attacker_peer,
            &[],
            vec![],
        ))
        .await
        .expect("attacker challenge");
    assert_eq!(response.status(), StatusCode::OK);
    let registration: AccountRegistrationChallenge =
        bitcode::decode(&body_bytes(response).await).expect("challenge");
    let attacker_x25519_response =
        solve_account_challenge(&attacker_secret, &registration.challenge);
    let wrong_xwing_response = [0; 32];
    let response = router
        .clone()
        .oneshot(request(
            Method::POST,
            &format!("/account/{kid_hex}/registration"),
            attacker_peer,
            &[],
            encode(&AccountRegistrationProof {
                public_key: victim_xwing.clone(),
                challenge_response: attacker_x25519_response,
                xwing_response: wrong_xwing_response,
            }),
        ))
        .await
        .expect("attacker proof");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let response = router
        .clone()
        .oneshot(request(
            Method::GET,
            &format!("/account/{kid_hex}"),
            attacker_peer,
            &[],
            vec![],
        ))
        .await
        .expect("still pending");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let victim_registration = RegisterAccountRequest {
        kid,
        pubkey: victim_pub,
        xwing_pubkey: victim_xwing.clone(),
        name: "owner".to_string(),
    };
    let response = router
        .clone()
        .oneshot(request(
            Method::POST,
            "/account",
            owner_peer,
            &[],
            encode(&victim_registration),
        ))
        .await
        .expect("victim replaces pending registration");
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let response = router
        .clone()
        .oneshot(request(
            Method::GET,
            &format!("/account/{kid_hex}/registration"),
            owner_peer,
            &[],
            vec![],
        ))
        .await
        .expect("owner challenge");
    assert_eq!(response.status(), StatusCode::OK);
    let registration: AccountRegistrationChallenge =
        bitcode::decode(&body_bytes(response).await).expect("challenge");
    let (challenge_response, xwing_response) =
        solve_registration_challenge(&victim_secret, &registration);
    let response = router
        .clone()
        .oneshot(request(
            Method::POST,
            &format!("/account/{kid_hex}/registration"),
            owner_peer,
            &[],
            encode(&AccountRegistrationProof {
                public_key: victim_xwing.clone(),
                challenge_response,
                xwing_response,
            }),
        ))
        .await
        .expect("victim proof");
    assert_eq!(response.status(), StatusCode::OK);
    let response = router
        .clone()
        .oneshot(request(
            Method::GET,
            &format!("/account/{kid_hex}"),
            owner_peer,
            &[],
            vec![],
        ))
        .await
        .expect("verified profile");
    assert_eq!(response.status(), StatusCode::OK);
    let profile: AccountProfileResponse = bitcode::decode(&body_bytes(response).await).unwrap();
    assert_eq!(profile.pubkey, victim_pub);
    assert_eq!(profile.name, "owner");
    let existing = router
        .clone()
        .oneshot(request(
            Method::POST,
            "/account",
            owner_peer,
            &[],
            encode(&victim_registration),
        ))
        .await
        .expect("verified account can register again");
    assert_eq!(existing.status(), StatusCode::OK);

    let stale = router
        .clone()
        .oneshot(request(
            Method::POST,
            &format!("/account/{kid_hex}/name"),
            owner_peer,
            &[],
            encode(&ChangeNameRequest {
                name: "stale".into(),
                challenge_response: attacker_x25519_response,
            }),
        ))
        .await
        .expect("stale registration proof");
    assert_eq!(stale.status(), StatusCode::UNAUTHORIZED);

    let stale = router
        .clone()
        .oneshot(request(
            Method::POST,
            &format!("/account/{kid_hex}/name"),
            owner_peer,
            &[],
            encode(&ChangeNameRequest {
                name: "registration-only".into(),
                challenge_response,
            }),
        ))
        .await
        .expect("registration proof at ordinary endpoint");
    assert_eq!(stale.status(), StatusCode::UNAUTHORIZED);

    let response = router
        .clone()
        .oneshot(request(
            Method::GET,
            &format!("/account/{kid_hex}/challenge"),
            owner_peer,
            &[],
            vec![],
        ))
        .await
        .expect("name challenge");
    let challenge: ChallengeResponse =
        bitcode::decode(&body_bytes(response).await).expect("challenge");
    let name_answer = open_challenge(
        &victim_secret,
        &challenge.ephemeral_pub,
        &challenge.nonce,
        &challenge.sealed,
    )
    .expect("solve name challenge");
    let response = router
        .clone()
        .oneshot(request(
            Method::POST,
            &format!("/account/{kid_hex}/name"),
            owner_peer,
            &[],
            encode(&ChangeNameRequest {
                name: "renamed".to_string(),
                challenge_response: name_answer,
            }),
        ))
        .await
        .expect("rename");
    assert_eq!(response.status(), StatusCode::OK);
    let response = router
        .clone()
        .oneshot(request(
            Method::POST,
            "/account",
            attacker_peer,
            &[],
            encode(&attacker_registration),
        ))
        .await
        .expect("conflicting re-register");
    assert_eq!(response.status(), StatusCode::CONFLICT);
    db.put_account(&AccountRecord {
        kid,
        pubkey: attacker_pub,
        name: "mallory".to_string(),
        created_at: 0,
        xwing_pubkey: Some(victim_xwing.clone()),
    })
    .await
    .expect("insert-only put_account");
    let response = router
        .clone()
        .oneshot(request(
            Method::GET,
            &format!("/account/{kid_hex}"),
            owner_peer,
            &[],
            vec![],
        ))
        .await
        .expect("profile after attempted overwrite");
    assert_eq!(response.status(), StatusCode::OK);
    let profile: AccountProfileResponse = bitcode::decode(&body_bytes(response).await).unwrap();
    assert_eq!(profile.pubkey, victim_pub);
    assert_eq!(profile.name, "renamed");
    let response = router
        .oneshot(request(
            Method::GET,
            &format!("/account/{kid_hex}/xwing"),
            owner_peer,
            &[],
            vec![],
        ))
        .await
        .expect("xwing profile");
    assert_eq!(response.status(), StatusCode::OK);
    let key: AccountXWingKeyResponse = bitcode::decode(&body_bytes(response).await).unwrap();
    assert_eq!(key.public_key, victim_xwing);
    let _ = std::fs::remove_dir_all(dir);
}
