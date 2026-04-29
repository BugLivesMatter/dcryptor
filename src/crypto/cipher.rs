// Both crates re-export the same aead traits; import once to avoid ambiguity.
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Nonce as AesNonce};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use std::io::{Read, Write};

use crate::crypto::CipherMode;
use crate::crypto::kdf::DerivedKeys;

pub const CHUNK_SIZE: usize = 65536; // 64 KiB

#[derive(Debug)]
pub enum CipherError {
    Io(std::io::Error),
    EncryptFailed(usize),
    DecryptFailed(usize),
    AuthFailed,
}

impl From<std::io::Error> for CipherError {
    fn from(e: std::io::Error) -> Self {
        CipherError::Io(e)
    }
}

impl std::fmt::Display for CipherError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CipherError::Io(e) => write!(f, "I/O error: {}", e),
            CipherError::EncryptFailed(n) => write!(f, "Encryption failed at chunk {}", n),
            CipherError::DecryptFailed(n) => write!(f, "Decryption failed at chunk {}", n),
            CipherError::AuthFailed => write!(f, "Authentication failed"),
        }
    }
}

/// Derive per-chunk nonce for XChaCha20 (24 bytes).
fn xchacha_chunk_nonce(base: &[u8; 24], chunk_idx: u64) -> XNonce {
    let mut nonce = *base;
    // XOR the last 8 bytes with the chunk index
    let idx_bytes = chunk_idx.to_le_bytes();
    for i in 0..8 {
        nonce[16 + i] ^= idx_bytes[i];
    }
    XNonce::from(nonce)
}

/// Derive per-chunk nonce for AES-GCM-SIV (12 bytes).
fn aes_chunk_nonce(base: &[u8; 12], chunk_idx: u64) -> AesNonce {
    let mut nonce = *base;
    // XOR the last 8 bytes with the chunk index
    let idx_bytes = chunk_idx.to_le_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= idx_bytes[i];
    }
    AesNonce::from(nonce)
}

fn chunk_aad(chunk_idx: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(13);
    aad.extend_from_slice(b"chunk\x00");
    aad.extend_from_slice(&chunk_idx.to_le_bytes());
    aad
}

pub fn encrypt_stream(
    input: &mut impl Read,
    output: &mut impl Write,
    keys: &DerivedKeys,
    base_nonce_chacha: &[u8; 24],
    base_nonce_aes: &[u8; 12],
    mode: CipherMode,
) -> Result<u64, CipherError> {
    let chacha = XChaCha20Poly1305::new_from_slice(&*keys.enc_key)
        .map_err(|_| CipherError::EncryptFailed(0))?;

    let aes = if mode == CipherMode::Paranoid {
        let k = keys.aes_key.as_ref().expect("paranoid mode must have aes_key");
        Some(
            Aes256GcmSiv::new_from_slice(&**k)
                .map_err(|_| CipherError::EncryptFailed(0))?,
        )
    } else {
        None
    };

    let mut chunk_idx: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut buf = vec![0u8; CHUNK_SIZE];

    loop {
        let mut read = 0;
        loop {
            match input.read(&mut buf[read..]) {
                Ok(0) => break,
                Ok(n) => {
                    read += n;
                    if read == CHUNK_SIZE {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(CipherError::Io(e)),
            }
        }
        if read == 0 {
            break;
        }

        total_bytes += read as u64;
        let plaintext = &buf[..read];
        let aad = chunk_aad(chunk_idx);

        // Layer 1: XChaCha20-Poly1305
        let nonce1 = xchacha_chunk_nonce(base_nonce_chacha, chunk_idx);
        let layer1 = chacha
            .encrypt(&nonce1, Payload { msg: plaintext, aad: &aad })
            .map_err(|_| CipherError::EncryptFailed(chunk_idx as usize))?;

        let ciphertext = if let Some(ref aes_cipher) = aes {
            // Layer 2: AES-256-GCM-SIV
            let nonce2 = aes_chunk_nonce(base_nonce_aes, chunk_idx);
            aes_cipher
                .encrypt(&nonce2, Payload { msg: &layer1, aad: &aad })
                .map_err(|_| CipherError::EncryptFailed(chunk_idx as usize))?
        } else {
            layer1
        };

        // Write: [u32 LE chunk length][ciphertext bytes]
        let len = ciphertext.len() as u32;
        output.write_all(&len.to_le_bytes())?;
        output.write_all(&ciphertext)?;

        chunk_idx += 1;
    }

    output.flush()?;
    Ok(total_bytes)
}

pub fn decrypt_stream(
    input: &mut impl Read,
    output: &mut impl Write,
    keys: &DerivedKeys,
    base_nonce_chacha: &[u8; 24],
    base_nonce_aes: &[u8; 12],
    mode: CipherMode,
    force: bool,
) -> Result<u64, CipherError> {
    let chacha = XChaCha20Poly1305::new_from_slice(&*keys.enc_key)
        .map_err(|_| CipherError::DecryptFailed(0))?;

    let aes = if mode == CipherMode::Paranoid {
        let k = keys.aes_key.as_ref().expect("paranoid mode must have aes_key");
        Some(
            Aes256GcmSiv::new_from_slice(&**k)
                .map_err(|_| CipherError::DecryptFailed(0))?,
        )
    } else {
        None
    };

    let mut chunk_idx: u64 = 0;
    let mut total_bytes: u64 = 0;

    loop {
        // Read chunk length prefix
        let mut len_buf = [0u8; 4];
        match input.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(CipherError::Io(e)),
        }
        let ct_len = u32::from_le_bytes(len_buf) as usize;
        let mut ciphertext = vec![0u8; ct_len];
        input.read_exact(&mut ciphertext)?;

        let aad = chunk_aad(chunk_idx);

        let layer1 = if let Some(ref aes_cipher) = aes {
            // Decrypt AES-256-GCM-SIV first (outer layer)
            let nonce2 = aes_chunk_nonce(base_nonce_aes, chunk_idx);
            match aes_cipher.decrypt(&nonce2, Payload { msg: &ciphertext, aad: &aad }) {
                Ok(v) => v,
                Err(_) => {
                    if force {
                        ciphertext.clone()
                    } else {
                        return Err(CipherError::AuthFailed);
                    }
                }
            }
        } else {
            ciphertext
        };

        // Decrypt XChaCha20-Poly1305 (inner layer)
        let nonce1 = xchacha_chunk_nonce(base_nonce_chacha, chunk_idx);
        let plaintext = match chacha.decrypt(&nonce1, Payload { msg: &layer1, aad: &aad }) {
            Ok(v) => v,
            Err(_) => {
                if force {
                    layer1
                } else {
                    return Err(CipherError::AuthFailed);
                }
            }
        };

        total_bytes += plaintext.len() as u64;
        output.write_all(&plaintext)?;
        chunk_idx += 1;
    }

    output.flush()?;
    Ok(total_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::kdf::{derive, KdfInput};
    use zeroize::Zeroizing;

    fn make_keys(mode: CipherMode) -> DerivedKeys {
        let hwid = [1u8; 64];
        let salt = [2u8; 32];
        derive(&KdfInput { password: "test", hwid: &hwid, filename: "abc", salt: &salt, mode })
            .unwrap()
    }

    #[test]
    fn test_encrypt_decrypt_baseline() {
        let keys = make_keys(CipherMode::Baseline);
        let plaintext = b"Hello, secret world! This is a test.";
        let base_nonce = [3u8; 24];
        let aes_nonce = [0u8; 12];

        let mut enc_buf = Vec::new();
        encrypt_stream(
            &mut plaintext.as_ref(),
            &mut enc_buf,
            &keys,
            &base_nonce,
            &aes_nonce,
            CipherMode::Baseline,
        )
        .unwrap();

        let mut dec_buf = Vec::new();
        decrypt_stream(
            &mut enc_buf.as_slice(),
            &mut dec_buf,
            &keys,
            &base_nonce,
            &aes_nonce,
            CipherMode::Baseline,
            false,
        )
        .unwrap();

        assert_eq!(dec_buf, plaintext);
    }

    #[test]
    fn test_encrypt_decrypt_paranoid() {
        let keys = make_keys(CipherMode::Paranoid);
        let plaintext = b"Paranoid mode test data, longer than a few bytes to be safe.";
        let base_nonce = [7u8; 24];
        let aes_nonce = [8u8; 12];

        let mut enc_buf = Vec::new();
        encrypt_stream(
            &mut plaintext.as_ref(),
            &mut enc_buf,
            &keys,
            &base_nonce,
            &aes_nonce,
            CipherMode::Paranoid,
        )
        .unwrap();

        let mut dec_buf = Vec::new();
        decrypt_stream(
            &mut enc_buf.as_slice(),
            &mut dec_buf,
            &keys,
            &base_nonce,
            &aes_nonce,
            CipherMode::Paranoid,
            false,
        )
        .unwrap();

        assert_eq!(dec_buf, plaintext);
    }

    #[test]
    fn test_decrypt_wrong_key_fails() {
        let keys_enc = make_keys(CipherMode::Baseline);
        let keys_dec = make_keys(CipherMode::Baseline); // same — but if we swap enc/mac/header keys it would fail
        // Use different passwords to get different keys
        let wrong_keys = {
            let hwid = [1u8; 64];
            let salt = [2u8; 32];
            derive(&KdfInput {
                password: "wrong",
                hwid: &hwid,
                filename: "abc",
                salt: &salt,
                mode: CipherMode::Baseline,
            })
            .unwrap()
        };

        let plaintext = b"secret data";
        let base_nonce = [3u8; 24];
        let aes_nonce = [0u8; 12];

        let mut enc_buf = Vec::new();
        encrypt_stream(
            &mut plaintext.as_ref(),
            &mut enc_buf,
            &keys_enc,
            &base_nonce,
            &aes_nonce,
            CipherMode::Baseline,
        )
        .unwrap();

        let mut dec_buf = Vec::new();
        let result = decrypt_stream(
            &mut enc_buf.as_slice(),
            &mut dec_buf,
            &wrong_keys,
            &base_nonce,
            &aes_nonce,
            CipherMode::Baseline,
            false,
        );
        assert!(matches!(result, Err(CipherError::AuthFailed)));
    }

    #[test]
    fn test_multi_chunk_roundtrip() {
        let keys = make_keys(CipherMode::Baseline);
        // Data larger than one chunk
        let plaintext: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let base_nonce = [5u8; 24];
        let aes_nonce = [0u8; 12];

        let mut enc_buf = Vec::new();
        let enc_bytes = encrypt_stream(
            &mut plaintext.as_slice(),
            &mut enc_buf,
            &keys,
            &base_nonce,
            &aes_nonce,
            CipherMode::Baseline,
        )
        .unwrap();
        assert_eq!(enc_bytes, plaintext.len() as u64);

        let mut dec_buf = Vec::new();
        decrypt_stream(
            &mut enc_buf.as_slice(),
            &mut dec_buf,
            &keys,
            &base_nonce,
            &aes_nonce,
            CipherMode::Baseline,
            false,
        )
        .unwrap();

        assert_eq!(dec_buf, plaintext);
    }
}
