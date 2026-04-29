use blake2::{
    digest::{KeyInit, Mac},
    Blake2bMac512,
};
use chacha20poly1305::{
    aead::{Aead, KeyInit as AeadKeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use sha2::Digest;
use std::io::{Read, Write};
use subtle::ConstantTimeEq;

use crate::crypto::CipherMode;

pub const MAGIC: &[u8; 8] = b"DCRYPT01";
pub const VERSION: u8 = 1;

pub struct FileHeader {
    pub version:       u8,
    pub mode:          CipherMode,
    pub nohwid:        bool,
    pub kdf_m_cost:    u32,
    pub kdf_t_cost:    u32,
    pub kdf_p_cost:    u32,
    pub file_salt:     [u8; 32],
    pub nonce_chacha:  [u8; 24],
    pub nonce_aes:     [u8; 12],
    pub original_size: u64,
    pub hwid_short:    [u8; 8],
    pub enc_filename:  Vec<u8>,
    pub header_mac:    [u8; 64],
}

#[derive(Debug)]
pub enum HeaderError {
    Io(std::io::Error),
    BadMagic,
    UnsupportedVersion,
    MacVerifyFailed,
    EncryptError,
    DecryptError,
}

impl From<std::io::Error> for HeaderError {
    fn from(e: std::io::Error) -> Self {
        HeaderError::Io(e)
    }
}

impl std::fmt::Display for HeaderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HeaderError::Io(e) => write!(f, "I/O error: {}", e),
            HeaderError::BadMagic => write!(f, "Not a dcrypt file (bad magic)"),
            HeaderError::UnsupportedVersion => write!(f, "Unsupported file version"),
            HeaderError::MacVerifyFailed => write!(f, "Header MAC verification failed"),
            HeaderError::EncryptError => write!(f, "Failed to encrypt filename"),
            HeaderError::DecryptError => write!(f, "Failed to decrypt filename"),
        }
    }
}

/// Encrypt the original filename into the header field.
/// Nonce is deterministic: derived from file_salt so it is unique per file.
pub fn encrypt_filename(
    header_key: &[u8; 32],
    file_salt: &[u8; 32],
    original_name: &str,
) -> Result<Vec<u8>, HeaderError> {
    let cipher =
        XChaCha20Poly1305::new_from_slice(header_key).map_err(|_| HeaderError::EncryptError)?;
    let nonce = fname_nonce(file_salt);
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload { msg: original_name.as_bytes(), aad: b"dcrypt-filename" },
        )
        .map_err(|_| HeaderError::EncryptError)?;
    Ok(ct)
}

pub fn decrypt_filename(
    header_key: &[u8; 32],
    file_salt: &[u8; 32],
    enc_filename: &[u8],
) -> Result<String, HeaderError> {
    let cipher =
        XChaCha20Poly1305::new_from_slice(header_key).map_err(|_| HeaderError::DecryptError)?;
    let nonce = fname_nonce(file_salt);
    let plain = cipher
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload { msg: enc_filename, aad: b"dcrypt-filename" },
        )
        .map_err(|_| HeaderError::DecryptError)?;
    String::from_utf8(plain).map_err(|_| HeaderError::DecryptError)
}

fn fname_nonce(file_salt: &[u8; 32]) -> [u8; 24] {
    let mut h = sha2::Sha256::new();
    Digest::update(&mut h, file_salt);
    Digest::update(&mut h, b"dcrypt-fname-nonce");
    let d = h.finalize();
    let mut n = [0u8; 24];
    n.copy_from_slice(&d[..24]);
    n
}

fn compute_header_mac(mac_key: &[u8; 64], body: &[u8]) -> [u8; 64] {
    let mut mac = <Blake2bMac512 as KeyInit>::new_from_slice(mac_key)
        .expect("64-byte key always valid");
    Mac::update(&mut mac, body);
    let out = mac.finalize().into_bytes();
    let mut result = [0u8; 64];
    result.copy_from_slice(&out);
    result
}

fn serialize_body(h: &FileHeader) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128 + h.enc_filename.len());
    buf.push(h.version);
    buf.push(h.mode as u8);
    buf.push(h.nohwid as u8);
    buf.extend_from_slice(&h.kdf_m_cost.to_le_bytes());
    buf.extend_from_slice(&h.kdf_t_cost.to_le_bytes());
    buf.extend_from_slice(&h.kdf_p_cost.to_le_bytes());
    buf.extend_from_slice(&h.file_salt);
    buf.extend_from_slice(&h.nonce_chacha);
    buf.extend_from_slice(&h.nonce_aes);
    buf.extend_from_slice(&h.original_size.to_le_bytes());
    buf.extend_from_slice(&h.hwid_short);
    let enc_len = h.enc_filename.len() as u16;
    buf.extend_from_slice(&enc_len.to_le_bytes());
    buf.extend_from_slice(&h.enc_filename);
    buf
}

pub fn write_header(w: &mut impl Write, h: &FileHeader, mac_key: &[u8; 64]) -> Result<(), HeaderError> {
    let body = serialize_body(h);
    let mac = compute_header_mac(mac_key, &body);
    w.write_all(MAGIC)?;
    w.write_all(&body)?;
    w.write_all(&mac)?;
    Ok(())
}

/// Returns (header, body_bytes) where body_bytes is used for MAC verification.
pub fn read_header(r: &mut impl Read) -> Result<(FileHeader, Vec<u8>), HeaderError> {
    let mut magic = [0u8; 8];
    r.read_exact(&mut magic)?;
    if &magic != MAGIC {
        return Err(HeaderError::BadMagic);
    }

    let mut version = [0u8; 1];
    r.read_exact(&mut version)?;
    if version[0] != VERSION {
        return Err(HeaderError::UnsupportedVersion);
    }

    let mut mode_b = [0u8; 1];
    r.read_exact(&mut mode_b)?;
    let mode = if mode_b[0] == 1 { CipherMode::Paranoid } else { CipherMode::Baseline };

    let mut nohwid_b = [0u8; 1];
    r.read_exact(&mut nohwid_b)?;
    let nohwid = nohwid_b[0] != 0;

    let mut kdf_m = [0u8; 4];
    r.read_exact(&mut kdf_m)?;
    let mut kdf_t = [0u8; 4];
    r.read_exact(&mut kdf_t)?;
    let mut kdf_p = [0u8; 4];
    r.read_exact(&mut kdf_p)?;

    let mut file_salt = [0u8; 32];
    r.read_exact(&mut file_salt)?;
    let mut nonce_chacha = [0u8; 24];
    r.read_exact(&mut nonce_chacha)?;
    let mut nonce_aes = [0u8; 12];
    r.read_exact(&mut nonce_aes)?;

    let mut size_b = [0u8; 8];
    r.read_exact(&mut size_b)?;
    let mut hwid_short = [0u8; 8];
    r.read_exact(&mut hwid_short)?;

    let mut enc_len_b = [0u8; 2];
    r.read_exact(&mut enc_len_b)?;
    let enc_len = u16::from_le_bytes(enc_len_b) as usize;
    let mut enc_filename = vec![0u8; enc_len];
    r.read_exact(&mut enc_filename)?;

    let mut header_mac = [0u8; 64];
    r.read_exact(&mut header_mac)?;

    let h = FileHeader {
        version: version[0],
        mode,
        nohwid,
        kdf_m_cost: u32::from_le_bytes(kdf_m),
        kdf_t_cost: u32::from_le_bytes(kdf_t),
        kdf_p_cost: u32::from_le_bytes(kdf_p),
        file_salt,
        nonce_chacha,
        nonce_aes,
        original_size: u64::from_le_bytes(size_b),
        hwid_short,
        enc_filename,
        header_mac,
    };
    let body = serialize_body(&h);
    Ok((h, body))
}

pub fn verify_header_mac(body: &[u8], stored_mac: &[u8; 64], mac_key: &[u8; 64]) -> bool {
    let expected = compute_header_mac(mac_key, body);
    expected.ct_eq(stored_mac).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_header() -> FileHeader {
        FileHeader {
            version: 1,
            mode: CipherMode::Baseline,
            nohwid: false,
            kdf_m_cost: 262144,
            kdf_t_cost: 4,
            kdf_p_cost: 4,
            file_salt: [1u8; 32],
            nonce_chacha: [2u8; 24],
            nonce_aes: [0u8; 12],
            original_size: 12345,
            hwid_short: [4u8; 8],
            enc_filename: vec![5u8; 32],
            header_mac: [0u8; 64],
        }
    }

    #[test]
    fn test_header_body_stable() {
        let h = make_header();
        let b1 = serialize_body(&h);
        let b2 = serialize_body(&h);
        assert_eq!(b1, b2);
    }

    #[test]
    fn test_header_mac_valid() {
        let h = make_header();
        let mac_key = [9u8; 64];
        let body = serialize_body(&h);
        let mac = compute_header_mac(&mac_key, &body);
        assert!(verify_header_mac(&body, &mac, &mac_key));
    }

    #[test]
    fn test_header_mac_tampered() {
        let h = make_header();
        let mac_key = [9u8; 64];
        let orig_body = serialize_body(&h);
        let mac = compute_header_mac(&mac_key, &orig_body);
        let mut tampered = orig_body.clone();
        tampered[5] ^= 0xFF;
        assert!(!verify_header_mac(&tampered, &mac, &mac_key));
    }

    #[test]
    fn test_header_roundtrip() {
        let mac_key = [9u8; 64];
        let header_key = [7u8; 32];
        let salt = [1u8; 32];
        let enc_fn = encrypt_filename(&header_key, &salt, "test.pdf").unwrap();
        let mut h = make_header();
        h.enc_filename = enc_fn.clone();
        h.file_salt = salt;

        let mut buf = Vec::new();
        write_header(&mut buf, &h, &mac_key).unwrap();

        let mut cursor = std::io::Cursor::new(&buf);
        let (h2, body) = read_header(&mut cursor).unwrap();
        assert!(verify_header_mac(&body, &h2.header_mac, &mac_key));
        assert_eq!(h2.original_size, h.original_size);
        assert_eq!(h2.enc_filename, enc_fn);

        let dec_name = decrypt_filename(&header_key, &salt, &h2.enc_filename).unwrap();
        assert_eq!(dec_name, "test.pdf");
    }

    #[test]
    fn test_encrypt_decrypt_filename() {
        let key = [7u8; 32];
        let salt = [8u8; 32];
        let name = "my secret document.xlsx";
        let enc = encrypt_filename(&key, &salt, name).unwrap();
        let dec = decrypt_filename(&key, &salt, &enc).unwrap();
        assert_eq!(dec, name);
    }
}
