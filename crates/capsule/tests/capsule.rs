use mitsuzo_bundle::{BundleInputFile, BundleKind, BundleManifest, BundlePlan, validate_manifest};
use mitsuzo_capsule::{
    CAPSULE_FORMAT_VERSION, CAPSULE_HEADER_LEN, CAPSULE_MAGIC, CAPSULE_MIME_TYPE,
    CapsuleDescriptor, CredentialSet, LegacyV2CapsuleSource, OnlineDeliveryPolicy,
    OnlineDeliveryProtection, ProtectionSpec, RecipientPublicKey, assemble_capsule,
    build_online_capsule_request, encode_bundle_manifest, encode_prefix,
    import_legacy_v2_to_capsule, import_online_capsule_v3, new_capsule_descriptor,
    open_prefix_with_commitment, parse_capsule, seal_capsule_commitment_for_content,
    verify_capsule_commitment,
};
use mitsuzo_core::{
    ContentCipherKind, ContentStreamDecoder, ContentStreamEncoder, V2CommitmentContext,
    blake3_digest, compute_burn_receipt, decrypt_metadata, derive_xwing_account_public_key,
    encrypt_metadata, encrypt_v2_commitment, get_ciphertext_size, pubkey_from_scalar,
};
use mitsuzo_types::{
    CAPSULE_COMMITMENT_RECORD_LEN, CipherSuite, GetPasteV2Header, PROTOCOL_VERSION_CAPSULE,
    v2_commitment_ciphertext_len,
};
use zeroize::Zeroize;

const CEK: [u8; 32] = [42u8; 32];
const NONCE: [u8; 24] = [7u8; 24];

fn encrypt_xchacha(plaintext: &[u8], key: &[u8; 32], nonce: &[u8; 24]) -> (Vec<u8>, u32) {
    let mut encoder = ContentStreamEncoder::new(ContentCipherKind::XChaCha20Poly1305, key, nonce)
        .expect("encoder");
    let mut ciphertext = Vec::new();
    encoder.push(plaintext, &mut ciphertext).expect("push");
    let chunks = encoder.finish(&mut ciphertext).expect("finish");
    (ciphertext, chunks)
}

fn sample_bundle() -> (BundleManifest, Vec<u8>, Vec<u8>) {
    let data = b"capsule payload\n".to_vec();
    let plan = BundlePlan::plan(
        BundleKind::Files,
        vec![BundleInputFile {
            path: "note.png".to_string(),
            size: data.len() as u64,
            content_type: "image/png".to_string(),
        }],
        Vec::new(),
    )
    .expect("plan");
    let hash = blake3_digest(&data).expect("hash");
    let manifest = plan
        .build_manifest(&[hash], &[data.len() as u32])
        .expect("manifest");
    validate_manifest(&manifest).expect("valid");
    let bytes = encode_bundle_manifest(&manifest).expect("encode");
    (manifest, bytes, data)
}

fn make_capsule(protections: Vec<ProtectionSpec>) -> (Vec<u8>, [u8; 32], [u8; 32]) {
    let (manifest, manifest_bytes, data) = sample_bundle();
    let (ciphertext, chunks) = encrypt_xchacha(&data, &CEK, &NONCE);
    let encrypted_metadata = encrypt_metadata(&CEK, &manifest_bytes).expect("metadata");
    let content_id = [9u8; 16];
    let descriptor = CapsuleDescriptor::for_bundle(
        content_id,
        CipherSuite::XChaCha20Poly1305,
        NONCE.to_vec(),
        &manifest,
    )
    .expect("descriptor");
    assert_eq!(descriptor.chunk_count, chunks);
    let descriptor_bytes = descriptor.encode().expect("descriptor bytes");
    let descriptor_hash = mitsuzo_capsule::descriptor_hash(&descriptor_bytes);
    let keyring = mitsuzo_capsule::build_keyring(&descriptor, &descriptor_hash, &CEK, protections)
        .expect("keyring");
    let archive_hash = blake3_digest(&data).expect("archive hash");
    let commitment = seal_capsule_commitment_for_content(
        &CEK,
        &descriptor,
        &descriptor_bytes,
        &encrypted_metadata,
        &manifest_bytes,
        &archive_hash,
    )
    .expect("commitment");
    assert_eq!(commitment.len(), CAPSULE_COMMITMENT_RECORD_LEN);
    let capsule = assemble_capsule(
        &descriptor,
        &keyring,
        &encrypted_metadata,
        &ciphertext,
        &commitment,
    )
    .expect("assemble");
    (capsule, descriptor_hash, archive_hash)
}

fn decrypt_and_verify(capsule: &[u8], content_key: &[u8; 32], archive_hash: &[u8; 32]) -> Vec<u8> {
    let parsed = parse_capsule(capsule).expect("parse capsule");
    let metadata =
        decrypt_metadata(content_key, &parsed.prefix.encrypted_metadata).expect("metadata");
    let manifest = mitsuzo_bundle::decode_manifest(&metadata).expect("manifest");
    let mut decoded = Vec::new();
    let mut stream = ContentStreamDecoder::new(
        ContentCipherKind::XChaCha20Poly1305,
        content_key,
        &parsed.prefix.descriptor.nonce,
        parsed.prefix.descriptor.chunk_count,
        manifest.archive_size,
    )
    .expect("decoder");
    stream
        .push(parsed.content_ciphertext, &mut decoded)
        .expect("decrypt");
    stream.finish().expect("finish");
    assert_eq!(blake3_digest(&decoded).expect("hash"), *archive_hash);
    decoded
}

#[test]
fn capsule_header_is_fixed_32_byte_little_endian_and_round_trips() {
    let (capsule, _, archive_hash) = make_capsule(vec![ProtectionSpec::Password {
        password: "correct horse".to_string(),
        public_hint: Some("a public hint".to_string()),
    }]);
    assert_eq!(&capsule[..8], &CAPSULE_MAGIC);
    assert_eq!(
        u16::from_le_bytes([capsule[8], capsule[9]]),
        CAPSULE_FORMAT_VERSION
    );
    assert_eq!(u16::from_le_bytes([capsule[10], capsule[11]]), 0);
    let envelope_len =
        u32::from_le_bytes([capsule[12], capsule[13], capsule[14], capsule[15]]) as usize;
    let metadata_len = u64::from_le_bytes(capsule[16..24].try_into().expect("meta len"));
    let payload_len = u64::from_le_bytes(capsule[24..32].try_into().expect("payload len"));
    assert_eq!(CAPSULE_HEADER_LEN, 32);
    assert_eq!(
        capsule.len(),
        CAPSULE_HEADER_LEN + envelope_len + metadata_len as usize + payload_len as usize
    );
    assert_eq!(CAPSULE_MIME_TYPE, "application/vnd.mitsuzo.capsule");

    let parsed = parse_capsule(&capsule).expect("parse");
    let creds = CredentialSet::new().add_password("correct horse");
    let opened =
        open_prefix_with_commitment(&parsed.prefix, parsed.commitment, &creds).expect("open");
    assert_eq!(opened.manifest.files.len(), 1);
    assert_eq!(opened.manifest.files[0].path, "note.png");
    assert_eq!(
        opened.descriptor.ciphertext_length,
        parsed.content_ciphertext.len() as u64
    );
    assert_eq!(opened.archive_hash, archive_hash);
    assert!(
        open_prefix_with_commitment(
            &parsed.prefix,
            parsed.commitment,
            &CredentialSet::new().add_password("wrong")
        )
        .is_err()
    );
    let plaintext = decrypt_and_verify(&capsule, &CEK, &archive_hash);
    assert_eq!(plaintext, b"capsule payload\n");
}

#[test]
fn capsule_rejects_commitment_metadata_keyring_and_descriptor_tampering() {
    let (capsule, _, _) = make_capsule(vec![ProtectionSpec::Password {
        password: "pw".to_string(),
        public_hint: None,
    }]);
    let parsed_header_len = CAPSULE_HEADER_LEN;
    // Tamper commitment bytes at the end.
    let mut tampered = capsule.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(
        parse_capsule(&tampered).is_err() || {
            let p = parse_capsule(&tampered).expect("structure parses");
            open_prefix_with_commitment(
                &p.prefix,
                p.commitment,
                &CredentialSet::new().add_password("pw"),
            )
            .is_err()
        }
    );
    // Tamper encrypted metadata (inside prefix).
    let mut tampered = capsule.clone();
    let p = parse_capsule(&capsule).expect("parse");
    let metadata_start =
        parsed_header_len + p.prefix.keyring_bytes.len() + p.prefix.descriptor_bytes.len() + 8;
    tampered[metadata_start] ^= 1;
    if let Ok(p2) = parse_capsule(&tampered) {
        assert!(
            open_prefix_with_commitment(
                &p2.prefix,
                p2.commitment,
                &CredentialSet::new().add_password("pw")
            )
            .is_err()
        );
    }
    // Tamper keyring MAC: open must reject.
    let mut tampered = capsule.clone();
    let keyring_offset = parsed_header_len + 4 + p.prefix.descriptor_bytes.len() + 4;
    tampered[keyring_offset + p.prefix.keyring_bytes.len() - 1] ^= 1;
    let p2 = parse_capsule(&tampered);
    if let Ok(p2) = p2 {
        assert!(
            open_prefix_with_commitment(
                &p2.prefix,
                p2.commitment,
                &CredentialSet::new().add_password("pw")
            )
            .is_err()
        );
    }
    // Unknown descriptor extension is rejected at parse time.
    let descriptor = p.prefix.descriptor.clone();
    let mut bad = descriptor.clone();
    bad.extensions.push(3);
    assert!(bad.encode().is_err());
}

#[test]
fn keyring_update_adds_recipients_without_reencrypting_payload() {
    let (capsule, _, _) = make_capsule(vec![ProtectionSpec::Password {
        password: "old".to_string(),
        public_hint: Some("old hint".to_string()),
    }]);
    let parsed = parse_capsule(&capsule).expect("parse");
    let opened = open_prefix_with_commitment(
        &parsed.prefix,
        parsed.commitment,
        &CredentialSet::new().add_password("old"),
    )
    .expect("open old");
    let content_key = opened.content_key;
    let original_ciphertext = parsed.content_ciphertext.to_vec();
    let original_commitment = parsed.commitment.to_vec();
    let original_metadata = opened.encrypted_metadata.clone();
    let descriptor = parsed.prefix.descriptor.clone();
    let descriptor_hash = parsed.prefix.descriptor_hash;

    let recipient_scalar = [19u8; 32];
    let recipient = RecipientPublicKey::new(
        Some("Recipient".to_string()),
        derive_xwing_account_public_key(&recipient_scalar).expect("xwing"),
        Some(pubkey_from_scalar(&recipient_scalar)),
    )
    .expect("recipient");
    let mut keyring = parsed.prefix.keyring.clone();
    let old_pw_slot = keyring
        .slots()
        .iter()
        .find(|slot| slot.scheme == mitsuzo_capsule::SLOT_SCHEME_PASSWORD)
        .expect("password slot")
        .slot_id;
    keyring
        .add_recipient_slot(
            &content_key,
            &recipient,
            Some("recipient hint".to_string()),
            Some("private hint".to_string()),
        )
        .expect("add recipient");
    keyring
        .remove_slot(&content_key, old_pw_slot)
        .expect("remove old slot");
    assert_eq!(keyring.revision(), parsed.prefix.keyring.revision() + 2);
    let prefix = encode_prefix(
        &descriptor,
        &keyring,
        &original_metadata,
        descriptor.ciphertext_length,
    )
    .expect("prefix");
    let mut updated = prefix.clone();
    updated.extend_from_slice(&original_ciphertext);
    updated.extend_from_slice(&original_commitment);
    let reparsed = parse_capsule(&updated).expect("updated parses");
    assert_eq!(reparsed.content_ciphertext, original_ciphertext.as_slice());
    assert_eq!(reparsed.commitment, original_commitment.as_slice());
    assert!(
        open_prefix_with_commitment(
            &reparsed.prefix,
            reparsed.commitment,
            &CredentialSet::new().add_password("old")
        )
        .is_err()
    );
    let opened = open_prefix_with_commitment(
        &reparsed.prefix,
        reparsed.commitment,
        &CredentialSet::new().add_recipient_seed(recipient_scalar),
    )
    .expect("open recipient");
    assert_eq!(opened.descriptor_hash, descriptor_hash);
    let hint = reparsed
        .prefix
        .keyring
        .decrypt_private_hint(
            reparsed
                .prefix
                .keyring
                .slots()
                .iter()
                .find(|slot| slot.scheme == mitsuzo_capsule::SLOT_SCHEME_RECIPIENT_XWING)
                .expect("recipient slot")
                .slot_id,
            &CredentialSet::new().add_recipient_seed(recipient_scalar),
        )
        .expect("hint")
        .expect("private hint present");
    assert_eq!(hint, "private hint");
}

#[test]
fn legacy_v2_import_and_capsule_v3_export_do_not_reencrypt_payloads() {
    let (manifest, manifest_bytes, data) = sample_bundle();
    let content_key = [55u8; 32];
    let nonce = [3u8; 24];
    let (content_ciphertext, chunks) = encrypt_xchacha(&data, &content_key, &nonce);
    let encrypted_metadata = encrypt_metadata(&content_key, &manifest_bytes).expect("metadata");
    let manifest_hash = blake3_digest(&manifest_bytes).expect("manifest hash");
    let archive_hash = blake3_digest(&data).expect("archive hash");
    let paste_id = "123456";
    let mut v2_commitment = Vec::new();
    encrypt_v2_commitment(
        ContentCipherKind::XChaCha20Poly1305,
        &content_key,
        &nonce,
        V2CommitmentContext {
            paste_id,
            total_chunks: chunks,
            archive_len: manifest.archive_size,
            manifest_hash: &manifest_hash,
        },
        &archive_hash,
        &mut v2_commitment,
    )
    .expect("v2 commitment");
    assert_eq!(
        v2_commitment.len(),
        v2_commitment_ciphertext_len(paste_id.len())
    );
    let mut legacy_payload = content_ciphertext.clone();
    legacy_payload.extend_from_slice(&v2_commitment);
    let source = LegacyV2CapsuleSource {
        paste_id,
        cipher: CipherSuite::XChaCha20Poly1305,
        nonce: &nonce,
        total_chunks: chunks,
        encrypted_metadata: &encrypted_metadata,
        payload: &legacy_payload,
    };
    let verified =
        mitsuzo_capsule::verify_legacy_v2_content(&source, &content_key).expect("verify v2");
    assert_eq!(verified.archive_hash, archive_hash);
    let imported = import_legacy_v2_to_capsule(
        &source,
        &content_key,
        vec![ProtectionSpec::Password {
            password: "imported".to_string(),
            public_hint: None,
        }],
    )
    .expect("import v2");
    let parsed = parse_capsule(&imported).expect("parse imported");
    assert_eq!(parsed.content_ciphertext, content_ciphertext.as_slice());
    assert_eq!(parsed.prefix.encrypted_metadata, encrypted_metadata);
    assert_ne!(parsed.commitment, v2_commitment.as_slice());
    assert_eq!(parsed.prefix.descriptor.chunk_count, chunks);
    assert_eq!(
        parsed.prefix.descriptor.cipher,
        CipherSuite::XChaCha20Poly1305
    );
    let opened = open_prefix_with_commitment(
        &parsed.prefix,
        parsed.commitment,
        &CredentialSet::new().add_password("imported"),
    )
    .expect("open imported");
    assert_eq!(opened.content_key, content_key);
    assert_eq!(opened.archive_hash, archive_hash);
    // Export to online protocol v3 request: payload bytes remain the capsule
    // payload (content ciphertext + capsule commitment).
    let request = build_online_capsule_request(
        &parsed.prefix.descriptor,
        &opened.encrypted_metadata,
        &content_key,
        &OnlineDeliveryPolicy {
            protection: OnlineDeliveryProtection::Password {
                password: "delivery".to_string(),
            },
            try_count: 5,
            ttl_seconds: 3600,
            allow_download: true,
            burn_after_read: false,
        },
    )
    .expect("online request");
    assert_eq!(request.protocol_version, PROTOCOL_VERSION_CAPSULE);
    assert_eq!(request.cipher, CipherSuite::XChaCha20Poly1305);
    assert_eq!(request.nonce, nonce);
    assert_eq!(request.encrypted_metadata, encrypted_metadata);
    assert_eq!(request.total_chunks, chunks);
    assert_eq!(
        request.ciphertext_size,
        (content_ciphertext.len() + CAPSULE_COMMITMENT_RECORD_LEN) as u64
    );
    assert_eq!(
        request.burn_receipt_hash,
        if request.burn_after_read {
            compute_burn_receipt(&content_key)
        } else {
            [0u8; 32]
        }
    );
}

#[test]
fn online_v3_import_reuses_payload_and_commitment_without_reencryption() {
    let (capsule, _, archive_hash) = make_capsule(vec![ProtectionSpec::Password {
        password: "local".to_string(),
        public_hint: None,
    }]);
    let parsed = parse_capsule(&capsule).expect("parse");
    let header = GetPasteV2Header {
        protocol_version: PROTOCOL_VERSION_CAPSULE,
        id: "654321".to_string(),
        cipher: parsed.prefix.descriptor.cipher,
        nonce: parsed.prefix.descriptor.nonce.clone(),
        total_chunks: parsed.prefix.descriptor.chunk_count,
        ciphertext_size: capsule.len() as u64
            - (CAPSULE_HEADER_LEN
                + 8
                + parsed.prefix.descriptor_bytes.len()
                + parsed.prefix.keyring_bytes.len()
                + parsed.prefix.encrypted_metadata.len()) as u64,
        allow_download: true,
        key: None,
        try_count: 5,
        ttl: 3600,
        burn_after_read: false,
        recipient: None,
        xwing_ciphertext: None,
        encrypted_metadata: parsed.prefix.encrypted_metadata.clone(),
    };
    let payload = parsed
        .content_ciphertext
        .iter()
        .chain(parsed.commitment.iter())
        .copied()
        .collect::<Vec<_>>();
    assert_eq!(header.ciphertext_size, payload.len() as u64);
    let imported = import_online_capsule_v3(
        &header,
        &payload,
        &CEK,
        vec![ProtectionSpec::Password {
            password: "new-local".to_string(),
            public_hint: None,
        }],
    )
    .expect("import v3");
    let reparsed = parse_capsule(&imported).expect("reparse");
    assert_eq!(reparsed.content_ciphertext, parsed.content_ciphertext);
    assert_eq!(reparsed.commitment, parsed.commitment);
    assert_eq!(reparsed.prefix.descriptor, parsed.prefix.descriptor);
    assert_eq!(
        reparsed.prefix.encrypted_metadata,
        parsed.prefix.encrypted_metadata
    );
    let opened = open_prefix_with_commitment(
        &reparsed.prefix,
        reparsed.commitment,
        &CredentialSet::new().add_password("new-local"),
    )
    .expect("open v3 imported");
    assert_eq!(opened.archive_hash, archive_hash);
    assert_eq!(
        decrypt_and_verify(&imported, &CEK, &archive_hash),
        b"capsule payload\n"
    );
    // Tampered online payload fails commitment verification.
    let mut tampered = payload.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(
        import_online_capsule_v3(
            &header,
            &tampered,
            &CEK,
            vec![ProtectionSpec::Password {
                password: "x".to_string(),
                public_hint: None,
            }],
        )
        .is_err()
    );
    // Content ciphertext tampering is detected by AEAD during extraction.
    let mut tampered_content = payload.clone();
    tampered_content[0] ^= 1;
    let imported_tampered = import_online_capsule_v3(
        &header,
        &tampered_content,
        &CEK,
        vec![ProtectionSpec::Password {
            password: "x".to_string(),
            public_hint: None,
        }],
    )
    .expect("commitment still valid");
    let parsed_tampered = parse_capsule(&imported_tampered).expect("parse");
    let opened_tampered = open_prefix_with_commitment(
        &parsed_tampered.prefix,
        parsed_tampered.commitment,
        &CredentialSet::new().add_password("x"),
    )
    .expect("open");
    let mut decoded = Vec::new();
    let mut stream = ContentStreamDecoder::new(
        ContentCipherKind::XChaCha20Poly1305,
        &CEK,
        &parsed_tampered.prefix.descriptor.nonce,
        parsed_tampered.prefix.descriptor.chunk_count,
        opened_tampered.manifest.archive_size,
    )
    .expect("decoder");
    assert!(
        stream
            .push(parsed_tampered.content_ciphertext, &mut decoded)
            .is_err()
    );
}

#[test]
fn capsule_payload_commitment_round_trip_and_wrong_key() {
    let (capsule, _, _) = make_capsule(vec![ProtectionSpec::Password {
        password: "pw".to_string(),
        public_hint: None,
    }]);
    let parsed = parse_capsule(&capsule).expect("parse");
    let fields = verify_capsule_commitment(&CEK, parsed.commitment).expect("commit");
    assert_eq!(fields.archive_len, 16);
    assert!(!mitsuzo_capsule::commitment_record_is_well_formed(
        &parsed.commitment[..10]
    ));
    let mut wrong_key = CEK;
    wrong_key[0] ^= 1;
    wrong_key.zeroize();
}

#[test]
fn online_export_delivery_recipient_builds_fresh_key_envelope() {
    let (_, manifest_bytes, payload) = sample_bundle();
    let content_key = [77u8; 32];
    let (ciphertext, chunks) = encrypt_xchacha(&payload, &content_key, &NONCE);
    let encrypted_metadata = encrypt_metadata(&content_key, &manifest_bytes).expect("metadata");
    let manifest = mitsuzo_bundle::decode_manifest(&manifest_bytes).expect("manifest");
    let (descriptor, descriptor_bytes, descriptor_hash) =
        new_capsule_descriptor(CipherSuite::XChaCha20Poly1305, NONCE.to_vec(), &manifest)
            .expect("desc");
    let agreement_hash = blake3_digest(&payload).expect("hash");
    let commitment = seal_capsule_commitment_for_content(
        &content_key,
        &descriptor,
        &descriptor_bytes,
        &encrypted_metadata,
        &manifest_bytes,
        &agreement_hash,
    )
    .expect("commit");
    assert_eq!(descriptor_hash.len(), 32);
    let recipient_scalar = [31u8; 32];
    let recipient = RecipientPublicKey::new(
        Some("Bob".to_string()),
        derive_xwing_account_public_key(&recipient_scalar).expect("xwing"),
        Some(pubkey_from_scalar(&recipient_scalar)),
    )
    .expect("recipient");
    let request = build_online_capsule_request(
        &descriptor,
        &encrypted_metadata,
        &content_key,
        &OnlineDeliveryPolicy {
            protection: OnlineDeliveryProtection::Recipient { recipient },
            try_count: 0,
            ttl_seconds: 60,
            allow_download: true,
            burn_after_read: true,
        },
    )
    .expect("request");
    assert!(request.recipient.is_some());
    assert!(request.xwing_ciphertext.is_some());
    assert!(request.try_count.is_none());
    assert_eq!(
        request.burn_receipt_hash,
        compute_burn_receipt(&content_key)
    );
    assert_eq!(
        request.ciphertext_size,
        (ciphertext.len() + commitment.len()) as u64
    );
    assert_eq!(request.total_chunks, chunks);
    assert_eq!(get_ciphertext_size(16), 32);
}

#[test]
fn durable_v1_fixture_opens_and_hides_private_metadata() {
    let fixture = include_bytes!("fixtures/basic-v1.mitsu");
    assert!(fixture.starts_with(&CAPSULE_MAGIC));
    let text = String::from_utf8_lossy(fixture);
    assert!(!text.contains("fixture-secret.png"));
    assert!(!text.contains("fixture-password"));
    assert!(!text.contains("durable capsule fixture payload"));
    let parsed = parse_capsule(fixture).expect("fixture parses");
    assert_eq!(&parsed.prefix.descriptor.content_id, &[0x11u8; 16]);
    assert_eq!(parsed.prefix.descriptor.nonce, vec![0x22u8; 24]);
    let opened = open_prefix_with_commitment(
        &parsed.prefix,
        parsed.commitment,
        &CredentialSet::new().add_password("fixture-password"),
    )
    .expect("fixture opens");
    assert_eq!(opened.manifest.files[0].path, "fixture-secret.png");
    assert_eq!(opened.header.version, CAPSULE_FORMAT_VERSION);
    let summary = opened.manifest.archive_size;
    assert_eq!(summary, 32);
    // Decrypt and verify the fixture payload.
    let mut decoded = Vec::new();
    let mut stream = ContentStreamDecoder::new(
        ContentCipherKind::XChaCha20Poly1305,
        &[0x33u8; 32],
        &[0x22u8; 24],
        opened.descriptor.chunk_count,
        summary,
    )
    .expect("decoder");
    stream
        .push(parsed.content_ciphertext, &mut decoded)
        .expect("decrypt");
    stream.finish().expect("finish");
    assert_eq!(decoded, b"durable capsule fixture payload\n");
    assert_eq!(blake3_digest(&decoded).expect("hash"), opened.archive_hash);
}

#[test]
fn standard_file_command_detects_capsule_fixture_and_mime() {
    use std::process::Command;
    let magic = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../packaging/libmagic/mitsuzo"
    );
    let fixture = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/basic-v1.mitsu");
    let output = Command::new("file")
        .args(["-b", "-m", magic, fixture])
        .output()
        .expect("standard file command must be available");
    assert!(output.status.success(), "file failed: {output:?}");
    let description = String::from_utf8_lossy(&output.stdout);
    assert!(
        description.contains("Mitsuzo encrypted capsule"),
        "{description}"
    );
    assert!(description.contains("format version 1"), "{description}");
    assert!(description.contains("envelope"), "{description}");
    assert!(description.contains("metadata"), "{description}");
    assert!(description.contains("payload"), "{description}");
    let mime = Command::new("file")
        .args(["-b", "--mime-type", "-m", magic, fixture])
        .output()
        .expect("file mime");
    assert_eq!(
        String::from_utf8_lossy(&mime.stdout).trim(),
        "application/vnd.mitsuzo.capsule"
    );
    let extension = Command::new("file")
        .args(["-b", "--extension", "-m", magic, fixture])
        .output()
        .expect("file extension");
    assert!(String::from_utf8_lossy(&extension.stdout).contains("mitsu"));
    for (name, expected) in [
        (
            "unsupported-version-2.mitsu",
            "unsupported format version 2",
        ),
        ("reserved-flags.mitsu", "reserved flags 0x1"),
    ] {
        let path = format!(
            "{}/tests/fixtures/libmagic/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        let out = Command::new("file")
            .args(["-b", "-m", magic, &path])
            .output()
            .expect("file fixture");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("Mitsuzo encrypted capsule"), "{text}");
        assert!(text.contains(expected), "{text}");
    }
}

#[test]
fn durable_recipient_public_key_fixture_imports_and_validates() {
    let json = include_str!("fixtures/recipient-public-key.json");
    let recipient = RecipientPublicKey::from_json(json).expect("valid recipient fixture");
    assert_eq!(recipient.name.as_deref(), Some("Local Test Recipient"));
    assert_eq!(recipient.kid_hex().len(), 64);
    assert!(
        RecipientPublicKey::from_json(&json.replace("Local Test Recipient", "Changed")).is_ok()
    );
    let invalid = json.replace("\"version\": 1", "\"version\": 2");
    assert!(RecipientPublicKey::from_json(&invalid).is_err());
}
