use mitsuzo_bundle::{
    BUNDLE_FORMAT_VERSION, BlockSegment, BundleError, BundleInputFile, BundleKind, BundleManifest,
    BundlePlan, CompressionKind, SOLID_BLOCK_SIZE, compress_block, decode_manifest,
    decompress_block, encode_manifest, extract_archive_stream, should_compress_path,
    validate_manifest, validate_path, verify_archive_stream,
};
use std::io::Cursor;

fn input(path: &str, data: &[u8], content_type: &str) -> (BundleInputFile, Vec<u8>) {
    (
        BundleInputFile {
            path: path.to_string(),
            size: data.len() as u64,
            content_type: content_type.to_string(),
        },
        data.to_vec(),
    )
}

fn read_segment(files: &[Vec<u8>], segment: &BlockSegment) -> Vec<u8> {
    let start = segment.file_offset as usize;
    let end = start + segment.length as usize;
    files[segment.file_index][start..end].to_vec()
}

fn build_archive(
    plan: &BundlePlan,
    files: &[Vec<u8>],
    hashes: &[[u8; 32]],
) -> (BundleManifest, Vec<u8>) {
    let mut compressed_sizes = Vec::new();
    let mut archive = Vec::new();
    for block in &plan.blocks {
        let mut raw = Vec::with_capacity(block.uncompressed_size as usize);
        for segment in &block.segments {
            raw.extend_from_slice(&read_segment(files, segment));
        }
        assert_eq!(raw.len(), block.uncompressed_size as usize);
        let compressed = compress_block(&raw, block.compression, block.uncompressed_size)
            .expect("compress block");
        compressed_sizes.push(compressed.len() as u32);
        archive.extend_from_slice(&compressed);
    }
    let manifest = plan
        .build_manifest(hashes, &compressed_sizes)
        .expect("build manifest");
    (manifest, archive)
}

#[test]
fn nested_bundle_plan_uses_solid_blocks_and_skips_precompressed_media() {
    let text_a = b"hello ".repeat(100);
    let png = vec![0x89, b'P', b'N', b'G', 1, 2, 3, 4];
    let text_b = b"world ".repeat(200);
    let (a, a_bytes) = input("docs/a.txt", &text_a, "text/plain");
    let (img, img_bytes) = input("media/photo.png", &png, "image/png");
    let (b, b_bytes) = input("docs/nested/b.txt", &text_b, "text/plain");
    let plan = BundlePlan::plan(
        BundleKind::Files,
        vec![a, img, b],
        vec!["empty-dir".into(), "docs/nested".into()],
    )
    .unwrap();
    assert_eq!(plan.blocks.len(), 3);
    assert_eq!(plan.blocks[0].compression, CompressionKind::Zstd);
    assert_eq!(plan.blocks[1].compression, CompressionKind::None);
    assert_eq!(plan.blocks[2].compression, CompressionKind::Zstd);
    assert_eq!(plan.blocks[0].segments.len(), 1);
    assert_eq!(plan.file_extents[0].len(), 1);
    assert_eq!(
        plan.total_uncompressed_size,
        (text_a.len() + png.len() + text_b.len()) as u64
    );

    let files = vec![a_bytes, img_bytes, b_bytes];
    let hashes = [
        mitsuzo_core::blake3_digest(&files[0]).unwrap(),
        mitsuzo_core::blake3_digest(&files[1]).unwrap(),
        mitsuzo_core::blake3_digest(&files[2]).unwrap(),
    ];
    let (manifest, archive) = build_archive(&plan, &files, &hashes);
    assert_eq!(manifest.kind, BundleKind::Files);
    assert_eq!(manifest.directories, vec!["docs/nested", "empty-dir"]);
    assert_eq!(manifest.archive_size, archive.len() as u64);
    assert_eq!(manifest.files[1].content_type, "image/png");
    let encoded = encode_manifest(&manifest).unwrap();
    assert_eq!(decode_manifest(&encoded).unwrap(), manifest);
    assert_eq!(
        mitsuzo_core::blake3_digest(&archive).unwrap(),
        verify_archive_stream(&manifest, Cursor::new(&archive))
            .unwrap()
            .archive_hash
    );
}

#[test]
fn multiple_files_share_one_block_and_large_files_span_multiple_blocks() {
    let small_a = b"A".repeat(1024);
    let large = vec![7u8; SOLID_BLOCK_SIZE + 12345];
    let small_b = b"B".repeat(2048);
    let (a, a_bytes) = input("a.bin", &small_a, "application/octet-stream");
    let (large_input, large_bytes) = input("big.bin", &large, "application/octet-stream");
    let (b, b_bytes) = input("b.bin", &small_b, "application/octet-stream");
    let plan = BundlePlan::plan(BundleKind::Files, vec![a, large_input, b], Vec::new()).unwrap();
    // The first small file and the large file share block 0; the large file
    // spans blocks at the exact 8 MiB uncompressed boundary and shares its
    // tail block with the last small file.
    assert_eq!(plan.blocks.len(), 2);
    assert_eq!(plan.blocks[0].segments.len(), 2);
    assert_eq!(plan.blocks[0].uncompressed_size as usize, SOLID_BLOCK_SIZE);
    assert_eq!(plan.blocks[1].segments.len(), 2);
    for (index, block) in plan.blocks.iter().enumerate() {
        assert_eq!(block.index, index as u32);
        assert!(block.uncompressed_size <= SOLID_BLOCK_SIZE as u32);
        assert!(block.uncompressed_size > 0);
    }
    assert!(
        plan.blocks
            .iter()
            .all(|block| block.compression == CompressionKind::Zstd)
    );
    let files = vec![a_bytes, large_bytes, b_bytes];
    let hashes = [
        mitsuzo_core::blake3_digest(&files[0]).unwrap(),
        mitsuzo_core::blake3_digest(&files[1]).unwrap(),
        mitsuzo_core::blake3_digest(&files[2]).unwrap(),
    ];
    let (manifest, archive) = build_archive(&plan, &files, &hashes);
    assert_eq!(validate_manifest(&manifest), Ok(()));

    // Reconstruct every file from streamed chunks; chunks arrive in offset
    // order and we verify only the requested large file too.
    let mut reconstructed = vec![Vec::new(); 3];
    let summary = extract_archive_stream(&manifest, Cursor::new(&archive), None, |chunk| {
        assert_eq!(
            chunk.file_offset,
            reconstructed[chunk.file_index].len() as u64
        );
        reconstructed[chunk.file_index].extend_from_slice(chunk.data);
        Ok(())
    })
    .unwrap();
    assert_eq!(summary.files_verified, 3);
    assert_eq!(reconstructed, files);
    assert_eq!(
        summary.archive_hash,
        mitsuzo_core::blake3_digest(&archive).unwrap()
    );

    let mut selected = Vec::new();
    let summary =
        extract_archive_stream(&manifest, Cursor::new(&archive), Some("big.bin"), |chunk| {
            assert_eq!(chunk.file_index, 1);
            selected.extend_from_slice(chunk.data);
            Ok(())
        })
        .unwrap();
    assert_eq!(summary.files_verified, 1);
    assert_eq!(selected, large);
}

#[test]
fn empty_files_and_text_bundles_round_trip() {
    let empty = Vec::new();
    let (empty_input, empty_bytes) = input("empty.txt", &empty, "text/plain");
    let note = b"secret note".to_vec();
    let (note_input, note_bytes) = input("dir/note.txt", &note, "text/plain");
    let plan =
        BundlePlan::plan(BundleKind::Files, vec![empty_input, note_input], Vec::new()).unwrap();
    let files = vec![empty_bytes, note_bytes];
    let hashes = [
        mitsuzo_core::blake3_digest(&files[0]).unwrap(),
        mitsuzo_core::blake3_digest(&files[1]).unwrap(),
    ];
    let (manifest, archive) = build_archive(&plan, &files, &hashes);
    let mut out = vec![Vec::new(); 2];
    let mut saw_empty = false;
    extract_archive_stream(&manifest, Cursor::new(&archive), None, |chunk| {
        if chunk.file_index == 0 {
            saw_empty = true;
        }
        out[chunk.file_index].extend_from_slice(chunk.data);
        Ok(())
    })
    .unwrap();
    assert!(!saw_empty);
    assert_eq!(out, files);
    let also_empty = Vec::new();
    let (only_empty, only_empty_bytes) = input("only.txt", &also_empty, "text/plain");
    let plan = BundlePlan::plan(BundleKind::Text, vec![only_empty], Vec::new()).unwrap();
    assert!(plan.blocks.is_empty());
    let (manifest, archive) = build_archive(
        &plan,
        &[only_empty_bytes],
        &[mitsuzo_core::blake3_digest(b"").unwrap()],
    );
    assert!(archive.is_empty());
    let mut selected = Vec::new();
    let summary = extract_archive_stream(
        &manifest,
        Cursor::new(&archive),
        Some("only.txt"),
        |chunk| {
            selected.extend_from_slice(chunk.data);
            Ok(())
        },
    )
    .unwrap();
    assert!(selected.is_empty());
    assert_eq!(summary.files_verified, 1);
    assert!(BundlePlan::plan(BundleKind::Text, Vec::new(), Vec::new()).is_ok());
    // Text manifests with invalid shape are rejected.
    let mut bad = manifest.clone();
    bad.files.clear();
    assert!(validate_manifest(&bad).is_err());
}

#[test]
fn does_not_compress_media_and_archives() {
    assert!(!should_compress_path("photo.JPG", "image/jpeg"));
    assert!(!should_compress_path("clip.mp4", "video/mp4"));
    assert!(!should_compress_path("archive.tar.gz", "application/gzip"));
    assert!(!should_compress_path("doc.pdf", "application/pdf"));
    assert!(!should_compress_path("font.woff2", "font/woff2"));
    assert!(!should_compress_path("bundle.zip", ""));
    assert!(!should_compress_path("unknown", "image/webp"));
    assert!(should_compress_path("notes.txt", "text/plain"));
    assert!(should_compress_path("code.rs", "text/plain"));
    assert!(should_compress_path("photo.svg", "image/svg+xml"));
    assert!(should_compress_path("archive.tar", "application/x-tar"));
    assert!(should_compress_path("no-extension", ""));
}

#[test]
fn path_validation_rejects_escape_and_conflicts() {
    for good in [
        "a",
        "dir/file.txt",
        "a/b/c.tar.gz",
        "..hidden",
        "space name.txt",
    ] {
        assert!(validate_path(good).is_ok(), "path should pass: {good}");
    }
    for bad in [
        "",
        "/etc/passwd",
        "../secret",
        "dir/../../secret",
        "a//b",
        "a/",
        "a\\b",
        "a\0b",
        "./a",
        &"x".repeat(1025),
    ] {
        assert!(validate_path(bad).is_err(), "path should fail: {bad:?}");
    }
    let file = BundleInputFile {
        path: "a".into(),
        size: 1,
        content_type: "text/plain".into(),
    };
    assert!(BundlePlan::plan(BundleKind::Files, vec![file.clone()], vec!["a/b".into()]).is_err());

    let (one, _) = input("a/b.txt", b"x", "text/plain");
    let plan = BundlePlan::plan(BundleKind::Files, vec![one], Vec::new()).unwrap();
    let (manifest, _) = build_archive(
        &plan,
        &[b"x".to_vec()],
        &[mitsuzo_core::blake3_digest(b"x").unwrap()],
    );
    let mut duplicate = manifest.clone();
    duplicate.files.push(duplicate.files[0].clone());
    assert!(validate_manifest(&duplicate).is_err());
    let mut traversal = manifest.clone();
    traversal.files[0].path = "../escape.txt".into();
    assert!(validate_manifest(&traversal).is_err());
    let mut conflict = manifest;
    conflict.directories.push("a/b.txt".into());
    assert!(validate_manifest(&conflict).is_err());
}

#[test]
fn manifest_validation_rejects_malformed_extents_blocks_and_bounds() {
    let data = b"some bundle content".repeat(10);
    let (file, bytes) = input("docs/file.txt", &data, "text/plain");
    let plan = BundlePlan::plan(BundleKind::Files, vec![file], Vec::new()).unwrap();
    let (manifest, archive) = build_archive(
        &plan,
        &[bytes],
        &[mitsuzo_core::blake3_digest(&data).unwrap()],
    );

    let mut bad_version = manifest.clone();
    bad_version.version = BUNDLE_FORMAT_VERSION + 1;
    assert!(validate_manifest(&bad_version).is_err());

    let mut bad_block_index = manifest.clone();
    bad_block_index.blocks[0].index = 2;
    assert!(validate_manifest(&bad_block_index).is_err());

    let mut bad_archive_size = manifest.clone();
    bad_archive_size.archive_size += 1;
    assert!(validate_manifest(&bad_archive_size).is_err());

    let mut zero_block = manifest.clone();
    zero_block.blocks[0].uncompressed_size = 0;
    assert!(validate_manifest(&zero_block).is_err());

    let mut extent_out_of_bounds = manifest.clone();
    extent_out_of_bounds.files[0].extents[0].block_offset += 1;
    assert!(validate_manifest(&extent_out_of_bounds).is_err());

    let mut extent_len = manifest.clone();
    extent_len.files[0].extents[0].length -= 1;
    assert!(validate_manifest(&extent_len).is_err());

    let mut file_size = manifest.clone();
    file_size.files[0].size += 1;
    assert!(validate_manifest(&file_size).is_err());

    let mut total_size = manifest.clone();
    total_size.total_uncompressed_size += 1;
    assert!(validate_manifest(&total_size).is_err());

    let mut bad_hash = manifest.clone();
    bad_hash.files[0].hash[0] ^= 1;
    assert_eq!(validate_manifest(&bad_hash), Ok(()));
    assert!(matches!(
        verify_archive_stream(&bad_hash, Cursor::new(&archive)),
        Err(BundleError::Integrity(_))
    ));

    let mut mutated_archive = archive.clone();
    mutated_archive[0] ^= 1;
    assert!(verify_archive_stream(&manifest, Cursor::new(&mutated_archive)).is_err());

    let mut missing_selected = manifest.clone();
    missing_selected.files[0].extents.clear();
    assert!(validate_manifest(&missing_selected).is_err());
}

#[test]
fn zstd_decompression_enforces_manifest_bounds() {
    let raw = vec![0u8; 1024 * 1024];
    let compressed = compress_block(&raw, CompressionKind::Zstd, raw.len() as u32).unwrap();
    assert!(compressed.len() < raw.len());
    assert_eq!(
        decompress_block(&compressed, CompressionKind::Zstd, raw.len() as u32).unwrap(),
        raw
    );
    // A decompression bomb is stopped at the authenticated expected size.
    assert!(decompress_block(&compressed, CompressionKind::Zstd, 1024).is_err());
    assert!(decompress_block(&compressed, CompressionKind::Zstd, raw.len() as u32 + 1).is_err());
    assert!(decompress_block(&compressed, CompressionKind::None, raw.len() as u32).is_err());
    assert!(decompress_block(&raw, CompressionKind::Zstd, raw.len() as u32).is_err());
    assert!(compress_block(&raw, CompressionKind::None, 12).is_err());
    assert!(decompress_block(&[], CompressionKind::None, 0).is_err());
    assert!(decompress_block(&raw, CompressionKind::None, (SOLID_BLOCK_SIZE + 1) as u32).is_err());
}

#[test]
fn manifest_round_trip_detects_arbitrary_bytes() {
    assert!(decode_manifest(&[]).is_err());
    assert!(decode_manifest(&[0xff; 7]).is_err());
}

#[test]
fn archive_extractor_accepts_arbitrary_feed_boundaries_and_rejects_extra_bytes() {
    use mitsuzo_bundle::ArchiveExtractor;
    let data = vec![9u8; 300_000];
    let (file, bytes) = input("docs/stream.bin", &data, "application/octet-stream");
    let plan = BundlePlan::plan(BundleKind::Files, vec![file], Vec::new()).unwrap();
    let (manifest, archive) = build_archive(
        &plan,
        &[bytes],
        &[mitsuzo_core::blake3_digest(&data).unwrap()],
    );
    let mut extractor = ArchiveExtractor::new(&manifest, Some("docs/stream.bin")).unwrap();
    let mut out = Vec::new();
    for chunk in archive.chunks(137) {
        extractor
            .feed(chunk, &mut |piece| {
                out.extend_from_slice(piece.data);
                Ok(())
            })
            .unwrap();
    }
    let summary = extractor.finish().unwrap();
    assert_eq!(out, data);
    assert_eq!(summary.files_verified, 1);
    assert_eq!(summary.bytes_processed, archive.len() as u64);

    let mut truncated = ArchiveExtractor::new(&manifest, None).unwrap();
    assert!(
        truncated
            .feed(&archive[..archive.len() - 1], &mut |_| Ok(()))
            .is_ok()
    );
    assert!(truncated.finish().is_err());

    let mut extra = ArchiveExtractor::new(&manifest, None).unwrap();
    let mut with_extra = archive.clone();
    with_extra.extend_from_slice(b"extra");
    assert!(extra.feed(&with_extra, &mut |_| Ok(())).is_err());
}
