//! End-to-end coverage for protocol v2 encrypted-metadata pastes.
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use backend::{
    AppState, RuntimeConfig, db::DataStore, rate_limit::RateLimiter, routes::api_router,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bitcode::encode;
use mitsuzo_core::encrypt_metadata;
use mitsuzo_types::{
    CipherSuite, CreatePasteV2Request, DataType, GetSaltResponse, InitPasteResponse, KeyEnvelope,
    PROTOCOL_VERSION_ENCRYPTED_BUNDLE, PasteAuthMode, VersionedPasteFrame, encode_v2_create,
    split_versioned_paste_frame, v2_commitment_ciphertext_len,
};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use tower::ServiceExt;

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);
const PASSWORD_HASH: [u8; 32] = [0x42; 32];
const CEK: [u8; 32] = [0x24; 32];

async fn test_state() -> (AppState, DataStore, PathBuf) {
    let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("mitsuzo-v2-test-{}-{id}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let db = DataStore::open(&dir).await.expect("open store");
    let config = RuntimeConfig {
        demo_mode: false,
        max_ttl_seconds: 43200,
        max_file_size: 64 * 1024 * 1024,
        trust_proxy: false,
        allowed_origins: Vec::new(),
    };
    let state = AppState::new(db.clone(), RateLimiter::new(), config);
    (state, db, dir)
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
    let mut request = builder.body(Body::from(body)).expect("request");
    request.extensions_mut().insert(ConnectInfo(
        format!("{peer}:12345").parse::<SocketAddr>().expect("peer"),
    ));
    request
}

async fn body_bytes(response: axum::response::Response) -> Vec<u8> {
    axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body")
        .to_vec()
}

fn v2_request(ciphertext_size: u64) -> CreatePasteV2Request {
    CreatePasteV2Request {
        protocol_version: PROTOCOL_VERSION_ENCRYPTED_BUNDLE,
        cipher: CipherSuite::XChaCha20Poly1305,
        nonce: vec![0x33; 24],
        salt: Some([0x11; 16]),
        password_hash: Some(PASSWORD_HASH),
        key: Some(KeyEnvelope {
            wrap_nonce: [0x44; 12],
            wrapped_key: [0x55; 48],
        }),
        try_count: Some(5),
        ttl_seconds: Some(3600),
        allow_download: true,
        burn_after_read: false,
        burn_receipt_hash: [0; 32],
        recipient: None,
        recipient_pub: None,
        xwing_ciphertext: None,
        total_chunks: 1,
        ciphertext_size,
        encrypted_metadata: encrypt_metadata(&CEK, b"opaque encrypted manifest").expect("test"),
    }
}

fn valid_ciphertext_size(archive_len: u64, total_chunks: u32) -> u64 {
    archive_len + u64::from(total_chunks) * 16 + v2_commitment_ciphertext_len(6) as u64
}

#[tokio::test]
async fn v2_encrypted_metadata_paste_round_trips_and_hides_file_metadata() {
    let (state, db, dir) = test_state().await;
    let router = api_router(state);
    let peer = "203.0.113.90";
    let ciphertext_size = valid_ciphertext_size(100, 1);
    let request_body = v2_request(ciphertext_size);
    let ciphertext: Vec<u8> = (0..ciphertext_size).map(|i| (i % 251) as u8).collect();
    assert_eq!(ciphertext.len() as u64, ciphertext_size);

    let init = router
        .clone()
        .oneshot(request(
            Method::POST,
            "/paste",
            peer,
            &[],
            encode_v2_create(&request_body),
        ))
        .await
        .expect("init");
    assert_eq!(init.status(), StatusCode::OK);
    let init: InitPasteResponse = bitcode::decode(&body_bytes(init).await).expect("decode init");
    let id = init.id;
    let token = STANDARD.encode(init.upload_token);

    let meta = db.get_meta(&id).await.expect("meta");
    assert_eq!(meta.data_type, DataType::Bundle);
    assert_eq!(meta.filename, None);
    assert_eq!(meta.content_type, None);
    assert_eq!(
        meta.encrypted_metadata,
        Some(request_body.encrypted_metadata.clone())
    );
    assert_eq!(meta.ciphertext_size, Some(ciphertext_size));

    // Upload the exact v2 ciphertext payload and complete.
    let upload = router
        .clone()
        .oneshot(request(
            Method::PUT,
            &format!("/paste/{id}/chunk/0"),
            peer,
            &[("x-upload-token", token.as_str())],
            ciphertext.clone(),
        ))
        .await
        .expect("upload");
    assert_eq!(upload.status(), StatusCode::OK);
    let complete = router
        .clone()
        .oneshot(request(
            Method::POST,
            &format!("/paste/{id}/complete"),
            peer,
            &[("x-upload-token", token.as_str())],
            vec![],
        ))
        .await
        .expect("complete");
    assert_eq!(complete.status(), StatusCode::OK);

    let salt = router
        .clone()
        .oneshot(request(
            Method::GET,
            &format!("/paste/{id}/salt"),
            peer,
            &[],
            vec![],
        ))
        .await
        .expect("salt");
    assert_eq!(salt.status(), StatusCode::OK);
    let salt: GetSaltResponse = bitcode::decode(&body_bytes(salt).await).expect("salt decode");
    assert_eq!(salt.mode, PasteAuthMode::Password);
    assert_eq!(salt.salt, Some(vec![0x11; 16]));

    // Wrong/missing credentials do not reveal the encrypted metadata.
    let unauthorized = router
        .clone()
        .oneshot(request(
            Method::GET,
            &format!("/paste/{id}/data"),
            peer,
            &[],
            vec![],
        ))
        .await
        .expect("unauthorized");
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

    let auth = STANDARD.encode(PASSWORD_HASH);
    let data = router
        .clone()
        .oneshot(request(
            Method::GET,
            &format!("/paste/{id}/data"),
            peer,
            &[("X-Password-Hash", auth.as_str())],
            vec![],
        ))
        .await
        .expect("data");
    assert_eq!(data.status(), StatusCode::OK);
    let body = body_bytes(data).await;
    match split_versioned_paste_frame(&body).expect("v2 frame") {
        VersionedPasteFrame::V2 {
            header,
            ciphertext: body_ct,
        } => {
            assert_eq!(header.id, id);
            assert_eq!(header.cipher, CipherSuite::XChaCha20Poly1305);
            assert_eq!(header.nonce, vec![0x33; 24]);
            assert_eq!(header.total_chunks, 1);
            assert_eq!(header.ciphertext_size, ciphertext_size);
            assert_eq!(header.encrypted_metadata, request_body.encrypted_metadata);
            assert!(header.key.is_some());
            assert_eq!(body_ct, ciphertext.as_slice());
            let opened =
                mitsuzo_core::decrypt_metadata(&CEK, &header.encrypted_metadata).expect("test");
            assert_eq!(opened, b"opaque encrypted manifest");
        }
        VersionedPasteFrame::Legacy { .. } | VersionedPasteFrame::Capsule { .. } => {
            panic!("expected v2 frame")
        }
    }

    // Legacy password endpoint cannot serve encrypted-metadata pastes.
    let legacy = router
        .oneshot(request(
            Method::GET,
            &format!("/paste/{id}"),
            peer,
            &[("X-Password-Hash", auth.as_str())],
            vec![],
        ))
        .await
        .expect("legacy endpoint");
    assert_eq!(legacy.status(), StatusCode::NOT_FOUND);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn v2_rejects_malformed_requests() {
    let (state, _db, dir) = test_state().await;
    let router = api_router(state);
    let peer = "203.0.113.91";
    let valid_size = valid_ciphertext_size(100, 1);

    let mut cases: Vec<CreatePasteV2Request> = Vec::new();
    let mut wrong_version = v2_request(valid_size);
    wrong_version.protocol_version = 1;
    cases.push(wrong_version);
    let mut zero_chunks = v2_request(valid_size);
    zero_chunks.total_chunks = 0;
    cases.push(zero_chunks);
    let mut short_payload = v2_request(v2_commitment_ciphertext_len(6) as u64);
    short_payload.encrypted_metadata = encrypt_metadata(&CEK, b"x").expect("test");
    cases.push(short_payload);
    let mut bad_nonce = v2_request(valid_size);
    bad_nonce.nonce = vec![0; 12];
    cases.push(bad_nonce);
    let mut no_magic = v2_request(valid_size);
    no_magic.encrypted_metadata = vec![1; 64];
    cases.push(no_magic);
    let mut missing_tries = v2_request(valid_size);
    missing_tries.try_count = None;
    cases.push(missing_tries);
    // Ciphertext size inconsistent with the declared chunk count.
    let mut bad_chunk_math = v2_request(valid_ciphertext_size(65537, 1));
    bad_chunk_math.encrypted_metadata = encrypt_metadata(&CEK, b"x").expect("test");
    cases.push(bad_chunk_math);

    for (index, case) in cases.into_iter().enumerate() {
        let response = router
            .clone()
            .oneshot(request(
                Method::POST,
                "/paste",
                peer,
                &[],
                encode_v2_create(&case),
            ))
            .await
            .expect("init");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "case {index}");
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// Guard against accidental plaintext metadata fields in the v2 wire type.
#[test]
fn v2_create_request_has_no_plaintext_metadata_fields() {
    let request = v2_request(1);
    let encoded = encode(&request);
    assert!(
        !encoded
            .windows(12)
            .any(|window| window == b"secret.txt\0\0")
    );
}

#[tokio::test]
async fn capsule_v3_paste_round_trips_and_uses_capsule_frame() {
    use mitsuzo_types::{
        CAPSULE_COMMITMENT_RECORD_LEN, CAPSULE_CREATE_FORMAT_MARKER, PROTOCOL_VERSION_CAPSULE,
        encode_capsule_create,
    };
    let (state, db, dir) = test_state().await;
    let router = api_router(state);
    let peer = "203.0.113.92";
    let archive_len = 100u64;
    let ciphertext_size = archive_len + 16 + CAPSULE_COMMITMENT_RECORD_LEN as u64;
    let mut request_body = v2_request(ciphertext_size);
    request_body.protocol_version = PROTOCOL_VERSION_CAPSULE;
    let mut encoded = encode_capsule_create(&request_body);
    assert_eq!(&encoded[..8], CAPSULE_CREATE_FORMAT_MARKER);
    // Ensure a mismatched marker/protocol pair is rejected.
    let mut wrong_protocol = encoded.clone();
    wrong_protocol[..8].copy_from_slice(mitsuzo_types::ENCRYPTED_CREATE_FORMAT_MARKER);
    let rejected = router
        .clone()
        .oneshot(request(Method::POST, "/paste", peer, &[], wrong_protocol))
        .await
        .expect("mismatch request");
    assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
    encoded.truncate(encoded.len());
    let init = router
        .clone()
        .oneshot(request(Method::POST, "/paste", peer, &[], encoded))
        .await
        .expect("init");
    assert_eq!(init.status(), StatusCode::OK);
    let init: InitPasteResponse = bitcode::decode(&body_bytes(init).await).expect("init decode");
    let id = init.id;
    let token = STANDARD.encode(init.upload_token);
    let meta = db.get_meta(&id).await.expect("meta");
    assert_eq!(meta.ciphertext_size, Some(ciphertext_size));
    assert_eq!(
        meta.encrypted_metadata,
        Some(request_body.encrypted_metadata.clone())
    );
    let ciphertext: Vec<u8> = (0..ciphertext_size).map(|i| (i % 251) as u8).collect();
    let upload = router
        .clone()
        .oneshot(request(
            Method::PUT,
            &format!("/paste/{id}/chunk/0"),
            peer,
            &[("x-upload-token", token.as_str())],
            ciphertext.clone(),
        ))
        .await
        .expect("upload");
    assert_eq!(upload.status(), StatusCode::OK);
    let complete = router
        .clone()
        .oneshot(request(
            Method::POST,
            &format!("/paste/{id}/complete"),
            peer,
            &[("x-upload-token", token.as_str())],
            vec![],
        ))
        .await
        .expect("complete");
    assert_eq!(complete.status(), StatusCode::OK);
    let auth = STANDARD.encode(PASSWORD_HASH);
    let data = router
        .oneshot(request(
            Method::GET,
            &format!("/paste/{id}/data"),
            peer,
            &[("X-Password-Hash", auth.as_str())],
            vec![],
        ))
        .await
        .expect("data");
    assert_eq!(data.status(), StatusCode::OK);
    let body = body_bytes(data).await;
    match split_versioned_paste_frame(&body).expect("v3 frame") {
        VersionedPasteFrame::Capsule {
            header,
            ciphertext: body_ct,
        } => {
            assert_eq!(header.protocol_version, PROTOCOL_VERSION_CAPSULE);
            assert_eq!(header.id, id);
            assert_eq!(header.ciphertext_size, ciphertext_size);
            assert_eq!(header.encrypted_metadata, request_body.encrypted_metadata);
            assert_eq!(body_ct, ciphertext.as_slice());
        }
        _ => panic!("expected capsule frame"),
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn multi_recipient_paste_authorizes_each_recipient_envelope() {
    use mitsuzo_core::{
        generate_x25519_keypair, open_challenge, open_content_key_for_xwing_account,
        seal_content_key_for_xwing,
    };
    use mitsuzo_types::{
        CreatePasteMultiRequest, MultiRecipientEnvelope, RecipientAuthChallenge, RecipientEnvelope,
        encode_multi_recipient_create,
    };
    let (state, db, dir) = test_state().await;
    let router = api_router(state.clone());
    let peer = "203.0.113.95";
    let mut accounts = Vec::new();
    for (index, name) in ["Alice", "Bob"].iter().enumerate() {
        let (scalar, pubkey) = generate_x25519_keypair().expect("x25519");
        let xwing_pubkey = mitsuzo_core::derive_xwing_account_public_key(&scalar).expect("xwing");
        let kid = mitsuzo_core::kid_from_xwing_pubkey(&xwing_pubkey);
        db.put_account(&mitsuzo_types::AccountRecord {
            kid,
            pubkey,
            name: (*name).to_string(),
            created_at: 1 + index as u64,
            xwing_pubkey: Some(xwing_pubkey.clone()),
        })
        .await
        .expect("account");
        accounts.push((scalar, pubkey, xwing_pubkey, kid));
    }
    let content_key = [0x41u8; 32];
    let encrypted_metadata =
        mitsuzo_core::encrypt_metadata(&content_key, b"multi manifest").expect("metadata");
    let recipients = accounts
        .iter()
        .map(|(_, pubkey, xwing_pubkey, kid)| {
            let (_shared, kem, nonce, sealed_cek) =
                seal_content_key_for_xwing(xwing_pubkey, &content_key).expect("seal");
            MultiRecipientEnvelope {
                recipient: RecipientEnvelope {
                    recipient_kid: *kid,
                    ephemeral_pub: [0u8; 32],
                    nonce,
                    sealed_cek,
                },
                recipient_pub: *pubkey,
                xwing_ciphertext: kem,
            }
        })
        .collect::<Vec<_>>();
    let ciphertext_size = valid_ciphertext_size(100, 1);
    let multi_request = CreatePasteMultiRequest {
        protocol_version: mitsuzo_types::PROTOCOL_VERSION_ENCRYPTED_BUNDLE,
        cipher: CipherSuite::XChaCha20Poly1305,
        nonce: vec![0x33; 24],
        ttl_seconds: Some(3600),
        allow_download: true,
        burn_after_read: false,
        burn_receipt_hash: [0; 32],
        total_chunks: 1,
        ciphertext_size,
        encrypted_metadata: encrypted_metadata.clone(),
        recipients,
    };
    let init = router
        .clone()
        .oneshot(request(
            Method::POST,
            "/paste",
            peer,
            &[],
            encode_multi_recipient_create(&multi_request),
        ))
        .await
        .expect("init");
    assert_eq!(init.status(), StatusCode::OK);
    let init: InitPasteResponse = bitcode::decode(&body_bytes(init).await).expect("init decode");
    let id = init.id;
    let token = STANDARD.encode(init.upload_token);
    let ciphertext: Vec<u8> = (0..ciphertext_size).map(|i| (i % 251) as u8).collect();
    let upload = router
        .clone()
        .oneshot(request(
            Method::PUT,
            &format!("/paste/{id}/chunk/0"),
            peer,
            &[("x-upload-token", token.as_str())],
            ciphertext.clone(),
        ))
        .await
        .expect("upload");
    assert_eq!(upload.status(), StatusCode::OK);
    let complete = router
        .clone()
        .oneshot(request(
            Method::POST,
            &format!("/paste/{id}/complete"),
            peer,
            &[("x-upload-token", token.as_str())],
            vec![],
        ))
        .await
        .expect("complete");
    assert_eq!(complete.status(), StatusCode::OK);

    let salt = router
        .clone()
        .oneshot(request(
            Method::GET,
            &format!("/paste/{id}/salt"),
            peer,
            &[],
            vec![],
        ))
        .await
        .expect("salt");
    assert_eq!(salt.status(), StatusCode::OK);
    let salt: GetSaltResponse = bitcode::decode(&body_bytes(salt).await).expect("salt decode");
    assert_eq!(salt.mode, PasteAuthMode::Recipient);
    assert!(
        salt.recipient.is_none(),
        "multi-recipient salt hides recipient list"
    );

    for (scalar, _pubkey, _xwing, kid) in &accounts {
        let kid_hex: String = kid.iter().map(|b| format!("{b:02x}")).collect();
        let challenge = router
            .clone()
            .oneshot(request(
                Method::GET,
                &format!("/paste/{id}/challenge"),
                peer,
                &[("x-account-kid", kid_hex.as_str())],
                vec![],
            ))
            .await
            .expect("challenge");
        assert_eq!(challenge.status(), StatusCode::OK);
        let challenge: RecipientAuthChallenge =
            bitcode::decode(&body_bytes(challenge).await).expect("challenge decode");
        let response_nonce = open_challenge(
            scalar,
            &challenge.challenge.ephemeral_pub,
            &challenge.challenge.nonce,
            &challenge.challenge.sealed,
        )
        .expect("solve");
        let prefix: String = kid[..20].iter().map(|b| format!("{b:02x}")).collect();
        let proof = format!("{}:{}", prefix, STANDARD.encode(response_nonce));
        let data = router
            .clone()
            .oneshot(request(
                Method::GET,
                &format!("/paste/{id}/data"),
                peer,
                &[("x-account-proof", proof.as_str())],
                vec![],
            ))
            .await
            .expect("data");
        assert_eq!(data.status(), StatusCode::OK);
        let body = body_bytes(data).await;
        match split_versioned_paste_frame(&body).expect("frame") {
            VersionedPasteFrame::V2 {
                header,
                ciphertext: payload,
            } => {
                assert_eq!(header.encrypted_metadata, encrypted_metadata);
                assert_eq!(payload, ciphertext.as_slice());
                let envelope = header.recipient.expect("recipient envelope");
                assert_eq!(&envelope.recipient_kid, kid);
                let kem = header.xwing_ciphertext.expect("xwing ciphertext");
                let opened = open_content_key_for_xwing_account(
                    scalar,
                    &kem,
                    &envelope.nonce,
                    &envelope.sealed_cek,
                )
                .expect("open content key");
                assert_eq!(opened, content_key);
            }
            _ => panic!("expected v2 frame"),
        }
        assert!(
            db.list_recipient_pastes(kid)
                .await
                .iter()
                .any(|listing| listing.id == id)
        );
    }
    // An unrelated account is not authorized and cannot obtain a challenge.
    let (stranger_scalar, stranger_pub) = generate_x25519_keypair().expect("x25519");
    let stranger_xwing =
        mitsuzo_core::derive_xwing_account_public_key(&stranger_scalar).expect("xwing");
    let stranger_kid = mitsuzo_core::kid_from_xwing_pubkey(&stranger_xwing);
    db.put_account(&mitsuzo_types::AccountRecord {
        kid: stranger_kid,
        pubkey: stranger_pub,
        name: "Stranger".to_string(),
        created_at: 3,
        xwing_pubkey: Some(stranger_xwing),
    })
    .await
    .expect("stranger");
    let stranger_hex: String = stranger_kid.iter().map(|b| format!("{b:02x}")).collect();
    let challenge = router
        .oneshot(request(
            Method::GET,
            &format!("/paste/{id}/challenge"),
            peer,
            &[("x-account-kid", stranger_hex.as_str())],
            vec![],
        ))
        .await
        .expect("stranger challenge");
    assert_eq!(challenge.status(), StatusCode::NOT_FOUND);
    let _ = std::fs::remove_dir_all(dir);
}
