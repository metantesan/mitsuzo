use crate::utils::sleep_ms;
use dioxus::prelude::*;
use mitsuzo_utils::ContentCipherKind;

const KIB: usize = 1024;
const MIB: usize = 1024 * 1024;
const DEFAULT_CHUNK_KIB: usize = 64;
const DECRYPT_POOL_BYTES: usize = 16 * MIB;
const PROGRESS_BYTES: usize = 4 * MIB;

#[derive(Clone, Copy, PartialEq)]
struct CipherResult {
    name: &'static str,
    encrypt_mib_s: f64,
    decrypt_mib_s: f64,
}

#[derive(Clone, PartialEq)]
struct BenchmarkReport {
    bytes: usize,
    chunk_size: usize,
    rows: Vec<CipherResult>,
}

#[derive(Clone, PartialEq)]
struct BenchmarkProgress {
    step: usize,
    phase: &'static str,
    cipher: String,
    chunk_size: usize,
    completed_chunks: usize,
    total_chunks: usize,
}

fn now_ms() -> Result<f64, String> {
    web_sys::window()
        .and_then(|window| window.performance())
        .map(|performance| performance.now())
        .ok_or_else(|| "High-resolution browser timer is unavailable".to_string())
}

fn chunk_size_label(chunk_size: usize) -> String {
    if chunk_size >= MIB && chunk_size.is_multiple_of(MIB) {
        format!("{} MiB", chunk_size / MIB)
    } else if chunk_size >= KIB && chunk_size.is_multiple_of(KIB) {
        format!("{} KiB", chunk_size / KIB)
    } else {
        format!("{chunk_size} bytes")
    }
}

async fn benchmark_cipher(
    cipher: ContentCipherKind,
    bytes: usize,
    chunk_size: usize,
    mut progress: impl FnMut(&'static str, usize, usize) + 'static,
) -> Result<CipherResult, String> {
    let mut key = [0u8; 32];
    let mut nonce = vec![0u8; cipher.nonce_len()];
    getrandom::fill(&mut key).map_err(|error| format!("Random key generation failed: {error}"))?;
    getrandom::fill(&mut nonce)
        .map_err(|error| format!("Random nonce generation failed: {error}"))?;

    // Reuse one chunk-sized buffer so large runs measure cipher throughput
    // without allocating the entire file and ciphertext in browser memory.
    let plaintext: Vec<u8> = (0..chunk_size)
        .map(|i| ((i * 31 + i / 251) & 0xff) as u8)
        .collect();
    let chunk_count = bytes.div_ceil(chunk_size);
    let last_chunk_len = bytes - (chunk_count - 1) * chunk_size;
    let has_partial_last = last_chunk_len < chunk_size;
    let progress_interval = (PROGRESS_BYTES / chunk_size).max(1);
    let mut encrypted = Vec::with_capacity(chunk_size + 16);
    let mut paused_ms = 0.0;
    progress("Encrypting", 0, chunk_count);
    sleep_ms(0).await;
    let encrypt_start = now_ms()?;
    for index in 0..chunk_count {
        let offset = index * chunk_size;
        let chunk_len = (bytes - offset).min(chunk_size);
        encrypted.clear();
        cipher.encrypt_chunk(
            &key,
            &nonce,
            index as u32,
            &plaintext[..chunk_len],
            &mut encrypted,
        )?;
        if (index + 1) % progress_interval == 0 && index + 1 < chunk_count {
            let pause_start = now_ms()?;
            progress("Encrypting", index + 1, chunk_count);
            sleep_ms(0).await;
            paused_ms += now_ms()? - pause_start;
        }
    }
    progress("Encrypting", chunk_count, chunk_count);
    let encrypt_seconds = ((now_ms()? - encrypt_start - paused_ms) / 1000.0).max(0.000_001);

    // Precompute a bounded pool of full-chunk ciphertexts outside the timed
    // section. Cycling through distinct chunk indexes exercises nonce
    // derivation while keeping retained ciphertext memory bounded.
    let full_chunk_count = if has_partial_last {
        chunk_count - 1
    } else {
        chunk_count
    };
    let decrypt_pool_len = full_chunk_count.min((DECRYPT_POOL_BYTES / chunk_size).max(1));
    let decrypt_sample_count = decrypt_pool_len + usize::from(has_partial_last);
    let mut encrypted_pool = Vec::with_capacity(decrypt_pool_len);
    progress("Preparing decryption samples", 0, decrypt_sample_count);
    sleep_ms(0).await;
    for index in 0..decrypt_pool_len {
        let mut chunk_ciphertext = Vec::with_capacity(chunk_size + 16);
        cipher.encrypt_chunk(
            &key,
            &nonce,
            index as u32,
            &plaintext,
            &mut chunk_ciphertext,
        )?;
        encrypted_pool.push(chunk_ciphertext);
        if (index + 1) % progress_interval == 0 && index + 1 < decrypt_sample_count {
            progress(
                "Preparing decryption samples",
                index + 1,
                decrypt_sample_count,
            );
            sleep_ms(0).await;
        }
    }
    let final_ciphertext = if has_partial_last {
        let mut chunk_ciphertext = Vec::with_capacity(last_chunk_len + 16);
        cipher.encrypt_chunk(
            &key,
            &nonce,
            0,
            &plaintext[..last_chunk_len],
            &mut chunk_ciphertext,
        )?;
        progress(
            "Preparing decryption samples",
            decrypt_sample_count,
            decrypt_sample_count,
        );
        Some(chunk_ciphertext)
    } else {
        progress(
            "Preparing decryption samples",
            decrypt_pool_len,
            decrypt_pool_len,
        );
        None
    };

    let mut decrypted_chunk = Vec::with_capacity(chunk_size);
    let mut decrypt_paused_ms = 0.0;
    progress("Decrypting", 0, chunk_count);
    sleep_ms(0).await;
    let decrypt_start = now_ms()?;
    for index in 0..chunk_count {
        decrypted_chunk.clear();
        if has_partial_last && index + 1 == chunk_count {
            let ciphertext = final_ciphertext
                .as_deref()
                .ok_or_else(|| format!("{} final chunk sample is missing", cipher_name(cipher)))?;
            cipher.decrypt_chunk(&key, &nonce, 0, ciphertext, &mut decrypted_chunk)?;
            if decrypted_chunk.as_slice() != &plaintext[..last_chunk_len] {
                return Err(format!(
                    "{} decryption did not match the input",
                    cipher_name(cipher)
                ));
            }
        } else {
            let pool_index = index % decrypt_pool_len;
            let ciphertext = encrypted_pool
                .get(pool_index)
                .ok_or_else(|| format!("{} decryption sample is missing", cipher_name(cipher)))?;
            cipher.decrypt_chunk(
                &key,
                &nonce,
                pool_index as u32,
                ciphertext,
                &mut decrypted_chunk,
            )?;
            if decrypted_chunk.as_slice() != plaintext.as_slice() {
                return Err(format!(
                    "{} decryption did not match the input",
                    cipher_name(cipher)
                ));
            }
        }
        if (index + 1) % progress_interval == 0 && index + 1 < chunk_count {
            let pause_start = now_ms()?;
            progress("Decrypting", index + 1, chunk_count);
            sleep_ms(0).await;
            decrypt_paused_ms += now_ms()? - pause_start;
        }
    }
    progress("Decrypting", chunk_count, chunk_count);
    let decrypt_seconds = ((now_ms()? - decrypt_start - decrypt_paused_ms) / 1000.0).max(0.000_001);
    let mib = bytes as f64 / MIB as f64;

    Ok(CipherResult {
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

#[component]
pub fn benchmark_view() -> Element {
    let mut size_mib = use_signal(|| 8usize);
    let mut chunk_kib = use_signal(|| DEFAULT_CHUNK_KIB);
    let mut running = use_signal(|| false);
    let mut progress = use_signal(|| None::<BenchmarkProgress>);
    let mut results = use_signal(|| None::<BenchmarkReport>);
    let mut error = use_signal(|| None::<String>);

    let run = move |_| {
        if *running.read() {
            return;
        }
        let bytes = *size_mib.read() * MIB;
        let chunk_size = *chunk_kib.read() * KIB;
        running.set(true);
        results.set(None);
        error.set(None);
        progress.set(Some(BenchmarkProgress {
            step: 0,
            phase: "Preparing benchmark",
            cipher: "Both ciphers".to_string(),
            chunk_size,
            completed_chunks: 0,
            total_chunks: 1,
        }));
        spawn(async move {
            let mut measured = Vec::with_capacity(2);
            for (cipher_index, cipher) in [
                ContentCipherKind::ChaCha20Poly1305,
                ContentCipherKind::XChaCha20Poly1305,
            ]
            .into_iter()
            .enumerate()
            {
                let label = cipher_name(cipher).to_string();
                let mut progress_signal = progress;
                match benchmark_cipher(cipher, bytes, chunk_size, move |phase, completed, total| {
                    let step = if phase == "Encrypting" {
                        cipher_index * 2 + 1
                    } else {
                        cipher_index * 2 + 2
                    };
                    progress_signal.set(Some(BenchmarkProgress {
                        step,
                        phase,
                        cipher: label.clone(),
                        chunk_size,
                        completed_chunks: completed,
                        total_chunks: total,
                    }));
                })
                .await
                {
                    Ok(result) => measured.push(result),
                    Err(reason) => {
                        error.set(Some(format!("{}: {reason}", cipher_name(cipher))));
                        progress.set(None);
                        running.set(false);
                        return;
                    }
                }
            }
            results.set(Some(BenchmarkReport {
                bytes,
                chunk_size,
                rows: measured,
            }));
            progress.set(None);
            running.set(false);
        });
    };

    let size_buttons = [1usize, 8, 64, 256, 1024];
    let chunk_size_buttons = [4usize, 16, 64, 256, 1024];
    let selected_chunk_size = *chunk_kib.read() * KIB;
    let selected_chunk_label = chunk_size_label(selected_chunk_size);
    let report = results.read().clone();
    let raw_results = report
        .as_ref()
        .map(|report| report.rows.clone())
        .unwrap_or_default();
    let max_rate = raw_results
        .iter()
        .map(|row| row.encrypt_mib_s.max(row.decrypt_mib_s))
        .fold(0.0, f64::max);
    let result_rows: Vec<(CipherResult, f64)> = raw_results
        .into_iter()
        .map(|row| {
            let width = if max_rate > 0.0 {
                row.encrypt_mib_s / max_rate * 100.0
            } else {
                0.0
            };
            (row, width)
        })
        .collect();
    let result_note = report.as_ref().map(|report| {
        format!(
            "{} MiB tested in {} chunks of {}. These results describe this browser and device. The benchmark does not upload data or contact the server.",
            report.bytes / MIB,
            report.bytes.div_ceil(report.chunk_size),
            chunk_size_label(report.chunk_size)
        )
    });
    let current_progress = progress.read().clone();

    rsx! {
        main {
            class: "max-w-4xl mx-auto px-4 py-10 text-text",
            header {
                class: "mb-10",
                p { class: "text-sm text-accent mb-3", "Browser performance lab" }
                h1 { class: "text-4xl sm:text-5xl font-bold tracking-tight mb-4", "How fast is encryption here?" }
                p { class: "max-w-2xl text-text-secondary leading-relaxed", "Measure the Rust/WebAssembly content ciphers Mitsuzo uses for paste data. It runs locally in this browser on one thread." }
            }

            section {
                class: "border border-border bg-surface rounded-xl p-5 sm:p-7 mb-7",
                div { class: "flex flex-col sm:flex-row sm:items-end sm:justify-between gap-5",
                    div { class: "flex flex-col gap-5",
                        div {
                            p { class: "text-sm text-text-secondary mb-3", "Data size" }
                            div { class: "flex flex-wrap gap-2", role: "group", aria_label: "Benchmark data size",
                                for size in size_buttons {
                                    button {
                                        class: if *size_mib.read() == size { "px-4 py-2 rounded-lg bg-accent text-bg font-semibold" } else { "px-4 py-2 rounded-lg border border-border text-text-secondary hover:text-text hover:border-accent focus-visible:outline focus-visible:outline-2 focus-visible:outline-accent" },
                                        disabled: *running.read(),
                                        aria_pressed: (*size_mib.read() == size).to_string(),
                                        onclick: move |_| size_mib.set(size),
                                        if size == 1024 { "1 GiB" } else { "{size} MiB" }
                                    }
                                }
                            }
                        }
                        div {
                            p { class: "text-sm text-text-secondary mb-3", "Chunk size" }
                            div { class: "flex flex-wrap gap-2", role: "group", aria_label: "Benchmark chunk size",
                                for size in chunk_size_buttons {
                                    button {
                                        class: if *chunk_kib.read() == size { "px-4 py-2 rounded-lg bg-accent text-bg font-semibold" } else { "px-4 py-2 rounded-lg border border-border text-text-secondary hover:text-text hover:border-accent focus-visible:outline focus-visible:outline-2 focus-visible:outline-accent" },
                                        disabled: *running.read(),
                                        aria_pressed: (*chunk_kib.read() == size).to_string(),
                                        onclick: move |_| chunk_kib.set(size),
                                        if size == 1024 { "1 MiB" } else { "{size} KiB" }
                                    }
                                }
                            }
                        }
                    }
                    button {
                        class: "px-6 py-3 rounded-lg bg-accent text-bg font-bold hover:bg-accent-hover disabled:opacity-50 disabled:cursor-wait focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent",
                        disabled: *running.read(),
                        onclick: run,
                        if *running.read() { "Running…" } else { "Run benchmark" }
                    }
                }
                p { class: "mt-5 text-xs leading-relaxed text-text-secondary", "Runs encrypt and decrypt over {selected_chunk_label} chunks, verifies decrypted bytes, and reports MiB/s. One reusable plaintext buffer and a bounded decrypt sample pool keep memory use independent of data size. Timer pauses for UI updates are excluded. This measures cipher throughput; browser file reads, full-paste buffering, and network upload are not included." }
            }

            if let Some(current) = current_progress.as_ref() {
                {
                    let percent = if current.total_chunks == 0 {
                        0.0
                    } else {
                        current.completed_chunks as f64 / current.total_chunks as f64 * 100.0
                    };
                    let total_bytes = *size_mib.read() * MIB;
                    let completed_mib = (current.completed_chunks * current.chunk_size)
                        .min(total_bytes)
                        / MIB;
                    let total_mib = total_bytes / MIB;
                    rsx! {
                        div {
                            class: "fixed bottom-4 right-4 z-50 w-[calc(100vw-2rem)] max-w-sm rounded-xl border border-border bg-surface p-4 shadow-2xl",
                            role: "status",
                            aria_live: "polite",
                            div { class: "flex items-start justify-between gap-4",
                                div {
                                    p { class: "text-xs font-semibold uppercase tracking-wide text-accent",
                                        if current.step == 0 { "Setup" } else { "Step {current.step} of 4" }
                                    }
                                    p { class: "mt-1 font-semibold text-text", "{current.cipher}" }
                                    p { class: "text-sm text-text-secondary", "{current.phase}" }
                                }
                                span { class: "shrink-0 font-mono text-sm text-text", "{percent:.0}%" }
                            }
                            div { class: "mt-4 h-2 overflow-hidden rounded-full bg-elevated",
                                div {
                                    class: "h-full rounded-full bg-accent transition-[width] duration-200",
                                    style: "width: {percent}%"
                                }
                            }
                            p { class: "mt-2 text-xs text-text-secondary",
                                "{current.completed_chunks} / {current.total_chunks} chunks · {completed_mib} / {total_mib} MiB"
                            }
                            if current.phase == "Preparing decryption samples" {
                                p { class: "mt-1 text-xs text-text-secondary", "Preparing a bounded sample set for the decrypt pass." }
                            }
                        }
                    }
                }
            }
            if let Some(message) = error.read().as_ref() {
                p { class: "mb-6 p-4 rounded-lg border border-error/40 text-error bg-error/10", role: "alert", "Benchmark failed: {message}" }
            }

            if !result_rows.is_empty() {
                section {
                    class: "border border-border rounded-xl overflow-hidden",
                    div { class: "grid grid-cols-[minmax(9rem,1.4fr)_1fr_1fr] gap-3 px-5 py-3 bg-elevated text-xs text-text-secondary",
                        span { "Cipher" }
                        span { class: "text-right", "Encrypt · MiB/s" }
                        span { class: "text-right", "Decrypt · MiB/s" }
                    }
                    for item in result_rows.iter() {
                        div { class: "px-5 py-5 border-t border-border",
                            div { class: "grid grid-cols-[minmax(9rem,1.4fr)_1fr_1fr] gap-3 items-baseline",
                                span { class: "font-semibold", "{item.0.name}" }
                                span { class: "text-right font-mono text-lg", "{item.0.encrypt_mib_s:.1}" }
                                span { class: "text-right font-mono text-lg", "{item.0.decrypt_mib_s:.1}" }
                            }
                            div { class: "mt-4 h-1.5 rounded-full bg-elevated overflow-hidden",
                                div {
                                    class: "h-full bg-accent rounded-full",
                                    style: "width: {item.1}%"
                                }
                            }
                        }
                    }
                    if let Some(note) = result_note.as_ref() {
                        p { class: "px-5 py-4 border-t border-border text-xs text-text-secondary", "{note}" }
                    }
                }
            } else if !*running.read() && error.read().is_none() {
                p { class: "text-sm text-text-secondary", "Choose a data size and run the test to see local results." }
            }
        }
    }
}
