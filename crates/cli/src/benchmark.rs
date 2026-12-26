use colored::Colorize;
use eyre::{Result, eyre};
use mitsuzo_utils::ContentCipherKind;
use std::hint::black_box;
use std::ops::Range;
use std::time::Instant;

const KIB: usize = 1024;
const MIB: usize = 1024 * 1024;
const DECRYPT_POOL_BYTES: usize = 16 * MIB;

struct CipherBenchmark {
    name: &'static str,
    encrypt_mib_s: f64,
    decrypt_mib_s: f64,
}

pub(crate) fn run(
    size_mib: u64,
    chunk_size_kib: u64,
    threads: Option<usize>,
    ciphers: &[ContentCipherKind],
) -> Result<()> {
    let (total_bytes, chunk_size, chunk_count) = validated_dimensions(size_mib, chunk_size_kib)?;
    let workers = resolve_workers(threads, chunk_count)?;

    println!("{}", "Mitsuzo local content cipher benchmark".bold());
    println!(
        "Data: {} · Chunk size: {} · Chunks: {} · Workers: {}",
        format_bytes(total_bytes),
        format_bytes(chunk_size),
        chunk_count,
        workers
    );
    println!(
        "Mode: {} in-memory cipher throughput",
        if workers > 1 {
            "multi-threaded"
        } else {
            "single-threaded"
        }
    );
    println!();
    println!(
        "{:<20} {:>18} {:>18}",
        "Cipher", "Encrypt (MiB/s)", "Decrypt (MiB/s)"
    );
    for cipher in ciphers {
        eprintln!(
            "{} Measuring {} ...",
            "·".bright_black(),
            cipher_name(*cipher)
        );
        let result = benchmark_cipher(*cipher, total_bytes, chunk_size, workers)?;
        println!(
            "{:<20} {:>18.1} {:>18.1}",
            result.name, result.encrypt_mib_s, result.decrypt_mib_s
        );
    }
    println!();
    println!("Results describe this machine only; no network requests are made.");
    Ok(())
}

fn validated_dimensions(size_mib: u64, chunk_size_kib: u64) -> Result<(usize, usize, usize)> {
    let total_bytes = usize::try_from(
        size_mib
            .checked_mul(MIB as u64)
            .ok_or_else(|| eyre!("Data size is too large"))?,
    )
    .map_err(|_| eyre!("Data size is too large for this platform"))?;
    let chunk_size = usize::try_from(
        chunk_size_kib
            .checked_mul(KIB as u64)
            .ok_or_else(|| eyre!("Chunk size is too large"))?,
    )
    .map_err(|_| eyre!("Chunk size is too large for this platform"))?;
    if total_bytes == 0 {
        return Err(eyre!("Data size must be greater than zero"));
    }
    if chunk_size == 0 {
        return Err(eyre!("Chunk size must be greater than zero"));
    }
    let chunk_count = total_bytes.div_ceil(chunk_size);
    if chunk_count > u32::MAX as usize {
        return Err(eyre!(
            "Chunk count {chunk_count} exceeds the supported limit of {}",
            u32::MAX
        ));
    }
    Ok((total_bytes, chunk_size, chunk_count))
}

fn resolve_workers(threads: Option<usize>, chunk_count: usize) -> Result<usize> {
    let requested = match threads {
        Some(0) => return Err(eyre!("Thread count must be greater than zero")),
        Some(count) => count,
        None => std::thread::available_parallelism()
            .map(|count| count.get())
            .unwrap_or(1),
    };
    Ok(requested.min(chunk_count.max(1)).max(1))
}

fn chunk_ranges(chunk_count: usize, workers: usize) -> Vec<Range<usize>> {
    let per_worker = chunk_count.div_ceil(workers).max(1);
    let mut ranges = Vec::new();
    for worker in 0..workers {
        let start = worker * per_worker;
        if start >= chunk_count {
            break;
        }
        ranges.push(start..(start + per_worker).min(chunk_count));
    }
    ranges
}

fn benchmark_cipher(
    cipher: ContentCipherKind,
    total_bytes: usize,
    chunk_size: usize,
    workers: usize,
) -> Result<CipherBenchmark> {
    let key = [0x42u8; 32];
    let nonce = vec![0x17u8; cipher.nonce_len()];
    let plaintext: Vec<u8> = (0..chunk_size)
        .map(|i| ((i * 31 + i / 251) & 0xff) as u8)
        .collect();
    let chunk_count = total_bytes.div_ceil(chunk_size);
    let last_chunk_len = total_bytes - (chunk_count - 1) * chunk_size;
    let has_partial_last = last_chunk_len < chunk_size;
    let ranges = chunk_ranges(chunk_count, workers);

    let encrypt_start = Instant::now();
    std::thread::scope(|scope| -> Result<()> {
        let mut handles = Vec::with_capacity(ranges.len());
        for range in &ranges {
            let range = range.clone();
            let key = &key;
            let nonce = &nonce;
            let plaintext = &plaintext;
            handles.push(scope.spawn(move || -> Result<()> {
                let mut encrypted = Vec::with_capacity(chunk_size + 16);
                for index in range {
                    let offset = index * chunk_size;
                    let chunk_len = (total_bytes - offset).min(chunk_size);
                    encrypted.clear();
                    cipher
                        .encrypt_chunk(
                            key,
                            nonce,
                            index as u32,
                            &plaintext[..chunk_len],
                            &mut encrypted,
                        )
                        .map_err(|error| eyre!("{error}"))?;
                    black_box(&encrypted);
                }
                Ok(())
            }));
        }
        for handle in handles {
            handle
                .join()
                .map_err(|_| eyre!("Benchmark worker thread panicked"))??;
        }
        Ok(())
    })?;
    let encrypt_seconds = encrypt_start.elapsed().as_secs_f64().max(1e-9);

    let full_chunk_count = if has_partial_last {
        chunk_count - 1
    } else {
        chunk_count
    };
    let pool_len = full_chunk_count.min((DECRYPT_POOL_BYTES / chunk_size).max(1));
    let mut encrypted_pool = Vec::with_capacity(pool_len);
    for index in 0..pool_len {
        let mut ciphertext = Vec::with_capacity(chunk_size + 16);
        cipher
            .encrypt_chunk(&key, &nonce, index as u32, &plaintext, &mut ciphertext)
            .map_err(|error| eyre!("{error}"))?;
        encrypted_pool.push(ciphertext);
    }
    let final_ciphertext = if has_partial_last {
        let mut ciphertext = Vec::with_capacity(last_chunk_len + 16);
        cipher
            .encrypt_chunk(
                &key,
                &nonce,
                0,
                &plaintext[..last_chunk_len],
                &mut ciphertext,
            )
            .map_err(|error| eyre!("{error}"))?;
        Some(ciphertext)
    } else {
        None
    };

    let decrypt_start = Instant::now();
    std::thread::scope(|scope| -> Result<()> {
        let mut handles = Vec::with_capacity(ranges.len());
        let encrypted_pool = &encrypted_pool;
        let final_ciphertext = final_ciphertext.as_deref();
        for range in &ranges {
            let range = range.clone();
            let key = &key;
            let nonce = &nonce;
            let plaintext = &plaintext;
            handles.push(scope.spawn(move || -> Result<()> {
                let mut decrypted = Vec::with_capacity(chunk_size);
                for index in range {
                    decrypted.clear();
                    if has_partial_last && index + 1 == chunk_count {
                        let ciphertext = final_ciphertext
                            .ok_or_else(|| eyre!("Missing final chunk ciphertext"))?;
                        cipher
                            .decrypt_chunk(key, nonce, 0, ciphertext, &mut decrypted)
                            .map_err(|error| eyre!("{error}"))?;
                        if decrypted.as_slice() != &plaintext[..last_chunk_len] {
                            return Err(eyre!(
                                "{} decryption did not match the input",
                                cipher_name(cipher)
                            ));
                        }
                    } else {
                        let pool_index = index % pool_len;
                        let ciphertext = encrypted_pool
                            .get(pool_index)
                            .ok_or_else(|| eyre!("Missing decryption sample"))?;
                        cipher
                            .decrypt_chunk(
                                key,
                                nonce,
                                pool_index as u32,
                                ciphertext,
                                &mut decrypted,
                            )
                            .map_err(|error| eyre!("{error}"))?;
                        if decrypted.as_slice() != plaintext.as_slice() {
                            return Err(eyre!(
                                "{} decryption did not match the input",
                                cipher_name(cipher)
                            ));
                        }
                    }
                    black_box(&decrypted);
                }
                Ok(())
            }));
        }
        for handle in handles {
            handle
                .join()
                .map_err(|_| eyre!("Benchmark worker thread panicked"))??;
        }
        Ok(())
    })?;
    let decrypt_seconds = decrypt_start.elapsed().as_secs_f64().max(1e-9);
    let mib = total_bytes as f64 / MIB as f64;

    Ok(CipherBenchmark {
        name: cipher_name(cipher),
        encrypt_mib_s: mib / encrypt_seconds,
        decrypt_mib_s: mib / decrypt_seconds,
    })
}

fn cipher_name(cipher: ContentCipherKind) -> &'static str {
    match cipher {
        ContentCipherKind::ChaCha20Poly1305 => "ChaCha20-Poly1305",
        ContentCipherKind::XChaCha20Poly1305 => "XChaCha20-Poly1305",
    }
}

fn format_bytes(bytes: usize) -> String {
    if bytes >= MIB && bytes.is_multiple_of(MIB) {
        format!("{} MiB", bytes / MIB)
    } else if bytes >= KIB && bytes.is_multiple_of(KIB) {
        format!("{} KiB", bytes / KIB)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} bytes")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_dimensions() {
        assert!(validated_dimensions(0, 64).is_err());
        assert!(validated_dimensions(1, 0).is_err());
        let (bytes, chunk_size, chunk_count) = validated_dimensions(8, 64).expect("dimensions");
        assert_eq!(bytes, 8 * MIB);
        assert_eq!(chunk_size, 64 * KIB);
        assert_eq!(chunk_count, 128);
    }

    #[test]
    fn resolves_worker_counts() {
        assert!(resolve_workers(Some(0), 4).is_err());
        assert_eq!(resolve_workers(Some(4), 2).expect("workers"), 2);
        assert_eq!(resolve_workers(Some(16), 128).expect("workers"), 16);
    }

    #[test]
    fn worker_ranges_cover_every_chunk_once() {
        let ranges = chunk_ranges(10, 3);
        let covered: Vec<usize> = ranges.iter().flat_map(|range| range.clone()).collect();
        assert_eq!(covered, (0..10).collect::<Vec<_>>());
        assert_eq!(chunk_ranges(2, 8).len(), 2);
    }

    #[test]
    fn benchmarks_partial_final_chunk_for_both_ciphers() {
        for cipher in [
            ContentCipherKind::ChaCha20Poly1305,
            ContentCipherKind::XChaCha20Poly1305,
        ] {
            let result = benchmark_cipher(cipher, 10_000, 4096, 3).expect("benchmark");
            assert!(result.encrypt_mib_s.is_finite());
            assert!(result.encrypt_mib_s > 0.0);
            assert!(result.decrypt_mib_s.is_finite());
            assert!(result.decrypt_mib_s > 0.0);
        }
    }
}
