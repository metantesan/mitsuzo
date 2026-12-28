//! Streaming content-encryption framing.
//!
//! Transport chunks (how ciphertext is uploaded/downloaded), content cipher
//! chunks (64 KiB AEAD records), and bundle blocks (8 MiB) are independent
//! layers. These helpers keep the content framing bounded to one 64 KiB
//! plaintext chunk plus at most one chunk of caller ciphertext while allowing
//! arbitrary byte boundaries from files, compression, or the network.

use crate::ContentCipherKind;
use crate::content::CHUNK_SIZE;
use zeroize::Zeroize;

const TAG_LEN: usize = 16;

pub struct ContentStreamEncoder {
    cipher: ContentCipherKind,
    key: [u8; 32],
    nonce: Vec<u8>,
    next_index: u32,
    buffer: Vec<u8>,
    finished: bool,
}

impl ContentStreamEncoder {
    pub fn new(cipher: ContentCipherKind, key: &[u8; 32], nonce: &[u8]) -> Result<Self, String> {
        if nonce.len() != cipher.nonce_len() {
            return Err("Content cipher nonce length mismatch".to_string());
        }
        Ok(Self {
            cipher,
            key: *key,
            nonce: nonce.to_vec(),
            next_index: 0,
            buffer: Vec::with_capacity(CHUNK_SIZE),
            finished: false,
        })
    }

    /// Encrypt as many full 64 KiB chunks as possible, appending ciphertext to
    /// `out`. Callers may keep `out` bounded and drain it to transport chunks
    /// independently of content-chunk boundaries.
    pub fn push(&mut self, mut data: &[u8], out: &mut Vec<u8>) -> Result<(), String> {
        self.ensure_not_finished()?;
        while !data.is_empty() {
            let available = CHUNK_SIZE - self.buffer.len();
            let take = available.min(data.len());
            self.buffer.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buffer.len() == CHUNK_SIZE {
                self.encrypt_buffer(out)?;
            }
        }
        Ok(())
    }

    /// Encrypt the remaining buffered plaintext (or one empty chunk for an
    /// empty archive) and return the total number of content chunks.
    pub fn finish(&mut self, out: &mut Vec<u8>) -> Result<u32, String> {
        self.ensure_not_finished()?;
        if !self.buffer.is_empty() || self.next_index == 0 {
            self.encrypt_buffer(out)?;
        }
        self.finished = true;
        Ok(self.next_index)
    }

    pub fn chunks_written(&self) -> u32 {
        self.next_index
    }

    fn ensure_not_finished(&self) -> Result<(), String> {
        if self.finished {
            Err("content stream encoder is already finished".to_string())
        } else {
            Ok(())
        }
    }

    fn encrypt_buffer(&mut self, out: &mut Vec<u8>) -> Result<(), String> {
        let index = self.next_index;
        self.next_index = self
            .next_index
            .checked_add(1)
            .ok_or_else(|| "Too many content chunks".to_string())?;
        let result = self
            .cipher
            .encrypt_chunk(&self.key, &self.nonce, index, &self.buffer, out);
        self.buffer.clear();
        result
    }
}

impl Drop for ContentStreamEncoder {
    fn drop(&mut self) {
        self.key.zeroize();
        self.buffer.zeroize();
    }
}

pub struct ContentStreamDecoder {
    cipher: ContentCipherKind,
    key: [u8; 32],
    nonce: Vec<u8>,
    next_index: u32,
    total_chunks: u32,
    remaining_plaintext: u64,
    pending: Vec<u8>,
    finished: bool,
}

impl ContentStreamDecoder {
    pub fn new(
        cipher: ContentCipherKind,
        key: &[u8; 32],
        nonce: &[u8],
        total_chunks: u32,
        plaintext_len: u64,
    ) -> Result<Self, String> {
        if nonce.len() != cipher.nonce_len() {
            return Err("Content cipher nonce length mismatch".to_string());
        }
        if total_chunks == 0 {
            return Err("total_chunks cannot be 0".to_string());
        }
        let expected_chunks = if plaintext_len == 0 {
            1
        } else {
            u32::try_from(plaintext_len.div_ceil(CHUNK_SIZE as u64))
                .map_err(|_| "Too many content chunks".to_string())?
        };
        if expected_chunks != total_chunks {
            return Err("Content chunk count does not match plaintext length".to_string());
        }
        Ok(Self {
            cipher,
            key: *key,
            nonce: nonce.to_vec(),
            next_index: 0,
            total_chunks,
            remaining_plaintext: plaintext_len,
            pending: Vec::with_capacity(CHUNK_SIZE + TAG_LEN),
            finished: false,
        })
    }

    /// Feed arbitrary ciphertext bytes belonging to data chunks and append
    /// authenticated plaintext to `out` as complete chunks become available.
    pub fn push(&mut self, mut ciphertext: &[u8], out: &mut Vec<u8>) -> Result<(), String> {
        if self.finished {
            return Err("content stream decoder is already finished".to_string());
        }
        while self.next_index < self.total_chunks && !ciphertext.is_empty() {
            let chunk_plaintext_len = self.remaining_plaintext.min(CHUNK_SIZE as u64) as usize;
            let needed = chunk_plaintext_len + TAG_LEN;
            let take = (needed - self.pending.len()).min(ciphertext.len());
            self.pending.extend_from_slice(&ciphertext[..take]);
            ciphertext = &ciphertext[take..];
            if self.pending.len() == needed {
                let before = out.len();
                self.cipher.decrypt_chunk(
                    &self.key,
                    &self.nonce,
                    self.next_index,
                    &self.pending,
                    out,
                )?;
                if out.len() - before != chunk_plaintext_len {
                    out.truncate(before);
                    self.pending.clear();
                    return Err("Decrypted content chunk length mismatch".to_string());
                }
                self.remaining_plaintext -= chunk_plaintext_len as u64;
                self.next_index += 1;
                self.pending.clear();
            }
        }
        if !ciphertext.is_empty() {
            return Err("Content stream contains trailing ciphertext".to_string());
        }
        Ok(())
    }

    /// Ensure the exact declared number of chunks was authenticated and no
    /// partial chunk remains.
    pub fn finish(&self) -> Result<(), String> {
        if self.finished {
            return Err("content stream decoder is already finished".to_string());
        }
        if self.next_index != self.total_chunks
            || self.remaining_plaintext != 0
            || !self.pending.is_empty()
        {
            return Err("Content stream is truncated".to_string());
        }
        Ok(())
    }

    pub fn mark_finished(&mut self) {
        self.finished = true;
    }
}

impl Drop for ContentStreamDecoder {
    fn drop(&mut self) {
        self.key.zeroize();
        self.pending.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{generate_content_key, get_ciphertext_size};

    fn collect_encrypted(
        cipher: ContentCipherKind,
        key: &[u8; 32],
        nonce: &[u8],
        plaintext: &[u8],
        split: usize,
    ) -> (Vec<u8>, u32) {
        let mut encoder = ContentStreamEncoder::new(cipher, key, nonce).unwrap();
        let mut ciphertext = Vec::new();
        for chunk in plaintext.chunks(split.max(1)) {
            encoder.push(chunk, &mut ciphertext).unwrap();
        }
        let chunks = encoder.finish(&mut ciphertext).unwrap();
        (ciphertext, chunks)
    }

    fn collect_decrypted(
        cipher: ContentCipherKind,
        key: &[u8; 32],
        nonce: &[u8],
        ciphertext: &[u8],
        chunks: u32,
        plaintext_len: u64,
        split: usize,
    ) -> Result<Vec<u8>, String> {
        let mut decoder = ContentStreamDecoder::new(cipher, key, nonce, chunks, plaintext_len)?;
        let mut plaintext = Vec::new();
        for chunk in ciphertext.chunks(split.max(1)) {
            decoder.push(chunk, &mut plaintext)?;
        }
        decoder.finish()?;
        Ok(plaintext)
    }

    #[test]
    fn streaming_framing_round_trips_arbitrary_boundaries() {
        for cipher in [
            ContentCipherKind::ChaCha20Poly1305,
            ContentCipherKind::XChaCha20Poly1305,
        ] {
            let key = generate_content_key().unwrap();
            let nonce = vec![0x5a; cipher.nonce_len()];
            for size in [
                0usize,
                1,
                CHUNK_SIZE - 1,
                CHUNK_SIZE,
                CHUNK_SIZE + 1,
                200_000,
            ] {
                let plaintext: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
                for split in [1usize, 7, 1024, CHUNK_SIZE, CHUNK_SIZE + 17] {
                    let (ciphertext, chunks) =
                        collect_encrypted(cipher, &key, &nonce, &plaintext, split);
                    let expected_chunks = if size == 0 {
                        1
                    } else {
                        size.div_ceil(CHUNK_SIZE) as u32
                    };
                    assert_eq!(chunks, expected_chunks);
                    assert_eq!(ciphertext.len(), get_ciphertext_size(size));
                    let decrypted = collect_decrypted(
                        cipher,
                        &key,
                        &nonce,
                        &ciphertext,
                        chunks,
                        size as u64,
                        split.max(13),
                    )
                    .unwrap();
                    assert_eq!(decrypted, plaintext);
                }
            }
        }
    }

    #[test]
    fn streaming_framing_rejects_tampering_truncation_and_mismatches() {
        let cipher = ContentCipherKind::XChaCha20Poly1305;
        let key = [7u8; 32];
        let nonce = [9u8; 24];
        let plaintext = vec![3u8; CHUNK_SIZE + 100];
        let (mut ciphertext, chunks) = collect_encrypted(cipher, &key, &nonce, &plaintext, 4096);
        assert!(
            ContentStreamDecoder::new(cipher, &key, &nonce, chunks + 1, plaintext.len() as u64)
                .is_err()
        );
        assert!(ContentStreamDecoder::new(cipher, &key, &nonce, 0, 0).is_err());
        assert!(
            ContentStreamDecoder::new(cipher, &key, &nonce[..12], chunks, plaintext.len() as u64)
                .is_err()
        );
        // Wrong key.
        assert!(
            collect_decrypted(
                cipher,
                &[8u8; 32],
                &nonce,
                &ciphertext,
                chunks,
                plaintext.len() as u64,
                1000
            )
            .is_err()
        );
        // Trailing ciphertext.
        let mut with_trailing = ciphertext.clone();
        with_trailing.push(0);
        assert!(
            collect_decrypted(
                cipher,
                &key,
                &nonce,
                &with_trailing,
                chunks,
                plaintext.len() as u64,
                1000
            )
            .is_err()
        );
        // Truncated.
        ciphertext.pop();
        let mut decoder =
            ContentStreamDecoder::new(cipher, &key, &nonce, chunks, plaintext.len() as u64)
                .unwrap();
        let mut out = Vec::new();
        let _ = decoder.push(&ciphertext, &mut out);
        assert!(decoder.finish().is_err());
        // Tampered chunk.
        let (mut fresh, chunks) = collect_encrypted(cipher, &key, &nonce, &plaintext, 4096);
        fresh[0] ^= 1;
        assert!(
            collect_decrypted(
                cipher,
                &key,
                &nonce,
                &fresh,
                chunks,
                plaintext.len() as u64,
                1000
            )
            .is_err()
        );
    }
}
